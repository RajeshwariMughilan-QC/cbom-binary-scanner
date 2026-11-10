"""Reachability of Python call sites across one bundle or one loose file (dossier 0027, R3).

The graph comes from the bytecode walker (`facts.code_facts(graph=...)`): per code object, the
resolved names it loads, the attribute names it loads, whether it runs whenever its enclosing
code runs, and the dynamic features it uses. Edges follow Python's documented semantics
(Language Reference, "The import system", "Class definitions", "Calls"):

- importing `a.b.c` runs the module code of `a`, `a.b` and `a.b.c`;
- a class body runs when the code defining it runs; lambdas, comprehensions and functions
  nested in a function are counted with that function (`facts._kind`);
- a module-level function is reached when reached code loads its name -- called or passed on
  (a callback is reached as surely as a call: the "address taken" rule of the native study);
- a reached class (its name loaded) makes all its methods reached: the code that calls them may
  be outside what is walked (`http.server` calls `do_GET`, `threading` calls `run`) -- class
  granularity, as Rapid Type Analysis treats instantiated types (Bacon & Sweeney, OOPSLA 1996);
- an attribute name loaded on an object of unknown type reaches every method of that name (Class
  Hierarchy Analysis by name, as PyCG falls back to for unresolved receivers).

Roots: a bundle's script entries (PyInstaller `s` entries: the program and its run-time hooks);
modules the analysis skips (the bundled standard library, crypto libraries' own code) count as
executed, so what they import is reached. A loose file with an `if __name__ == "__main__"` guard
is a script (its module code is the root); without one it is a library module, whose public names
(PEP 8: no leading underscore) are its API and so its roots, as a native library's exports are.

`eval`, `exec`, `compile`, `__import__`, and `getattr` / `importlib.import_module` with a name
computed at run time, in reached code, turn "no path" into `unknown`. Dynamic imports inside the
skipped modules are not counted (plugin loaders there would make every verdict unknown): a
stated limit (dossier 0027 section 7).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.params.reachability import Reach, reach
from cbom_binary_scanner._internal.python.facts import CodeNode


@dataclass(frozen=True)
class PythonUnit:
    """One module of a bundle or one loose file, as reachability needs it."""

    module: str
    nodes: Mapping[str, CodeNode] = field(default_factory=dict)  # caller label -> node
    entry: bool = False  # a bundle's script entry
    loose: bool = False  # not in a bundle: script or library by its `__main__` guard
    main_guard: bool = False
    skipped_imports: frozenset[str] = frozenset()  # absolute imports of a skipped module


def _module_label(module: str) -> str:
    return f"{module}:<module>" if module else "<module>"


def _graph(units: Iterable[PythonUnit]) -> tuple[dict[str, set[str]], list[str]]:
    units = list(units)
    nodes = {label: node for u in units for label, node in u.nodes.items()}
    module_code = {u.module: _module_label(u.module) for u in units if u.nodes}
    by_dotted: dict[str, str] = {}
    methods_of: dict[str, list[str]] = {}  # class label -> its methods
    methods_named: dict[str, list[str]] = {}  # method name -> methods of every class
    children: dict[str, list[str]] = {}
    for label, node in nodes.items():
        if node.qual and "<locals>" not in node.qual:
            by_dotted[f"{node.module}.{node.qual}" if node.module else node.qual] = label
        if node.kind in ("class", "inline") and node.parent:
            children.setdefault(node.parent, []).append(label)
        parent = nodes.get(node.parent)
        if node.kind == "function" and parent is not None and parent.kind == "class":
            methods_of.setdefault(node.parent, []).append(label)
            methods_named.setdefault(node.qual.rsplit(".", 1)[-1], []).append(label)

    def resolve(ref: str) -> set[str]:
        out: set[str] = set()
        parts = ref.split(".")
        for i in range(1, len(parts) + 1):
            prefix = ".".join(parts[:i])
            if prefix in module_code:
                out.add(module_code[prefix])
        target = by_dotted.get(ref)
        if target is not None:
            out.add(target)
            out.update(methods_of.get(target, ()))  # a class: all its methods
        return out

    edges: dict[str, set[str]] = {}
    for label, node in nodes.items():
        targets = set(children.get(label, ()))
        for ref in node.refs:
            targets |= resolve(ref)
        for attr in node.attrs:
            targets.update(methods_named.get(attr, ()))
        targets.discard(label)
        edges[label] = targets

    roots: list[str] = []
    for u in units:
        if not u.nodes:  # a skipped module: executed; what it imports is reached
            for name in u.skipped_imports:
                roots.extend(resolve(name))
            continue
        if u.entry or (u.loose and u.main_guard):
            roots.append(_module_label(u.module))
        elif u.loose:  # a library module: its module code and its public names
            roots.append(_module_label(u.module))
            for label, node in u.nodes.items():
                top = node.qual.split(".", 1)[0]
                if node.qual and "<locals>" not in node.qual and not top.startswith("_"):
                    roots.append(label)
    return edges, roots


def python_reach(units: Iterable[PythonUnit], callers: Iterable[str]) -> dict[str, Reach]:
    """Verdicts for the call sites' callers (caller labels) of one bundle or loose file."""
    units = list(units)
    edges, roots = _graph(units)
    reached: set[str] = set()
    stack = list(roots)
    while stack:
        label = stack.pop()
        if label not in reached:
            reached.add(label)
            stack.extend(edges.get(label, ()))
    nodes = {label: node for u in units for label, node in u.nodes.items()}
    dynamic = sorted({reason for label in reached for reason in nodes[label].opaque})
    opaque = ""
    if dynamic:
        more = f" and {len(dynamic) - 3} more" if len(dynamic) > 3 else ""
        shown = ", ".join(dynamic[:3]) + more
        opaque = f"reached code uses {shown}"
    if not roots:
        return {c: Reach("unknown", "no entry point found for this Python code") for c in callers}
    return reach(edges, roots, callers, opaque=opaque, roots_described="the entry script")
