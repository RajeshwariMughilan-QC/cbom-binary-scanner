"""Reachability of JavaScript / PHP / Ruby call sites within one file (dossier 0034 M5, 0027).

The same model as Python's (python/reach.py) and the shared verdicts (params/reachability.py),
built per file from what each walker reads while it walks:

- `defined`: every function / method the file defines, by the caller label its call sites use;
- `refs`: the names each function's own code mentions -- a call, a method name after `.` / `->`
  / `::`, or a name passed on (a callback is reached as surely as a call: the "address taken"
  rule). An edge goes to every defined function of that name: Class Hierarchy Analysis by name,
  as for Python receivers of unknown type, so a "yes" may over-approximate, never a "no";
- `roots`: what runs or can be called from outside this file. A file's top-level code always
  runs when it is loaded; so can anything another file may call: every PHP function and public
  method, every Ruby method not declared `private` / `protected`, and the top-level function
  declarations of a JavaScript script without `import` / `export` / `require` (browser scripts
  share one global scope). A JavaScript module's other functions are reachable only through
  references from its own code -- its exports are such references;
- `opaque`: dynamic features that call code a static graph cannot name (`eval`, a computed
  `require`, PHP's `$f()` / `call_user_func`, Ruby's `send` / `instance_eval`). Any of them in
  the file turns "no path" into `unknown`.

So `no` means: nothing in this file references the function, nothing outside it can call it,
and the file uses no dynamic call.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.params.reachability import YES, Reach, reach

_SHORT = re.compile(r"[^.#:\\]+$")


@dataclass
class Graph:
    top: str  # the label of the file's top-level code ("<module>", "<main>")
    defined: set[str] = field(default_factory=set)
    refs: dict[str, set[str]] = field(default_factory=dict)
    roots: set[str] = field(default_factory=set)
    opaque: set[str] = field(default_factory=set)

    def ref(self, caller: str, name: str) -> None:
        if name:
            self.refs.setdefault(caller, set()).add(name)


def short(label: str) -> str:
    """`Vault#seal` / `App\\Box::seal` / `require_store.seal` -> `seal`."""
    found = _SHORT.search(label)
    return found.group(0) if found else label


def script_reach(graph: Graph, callers: Iterable[str]) -> dict[str, Reach]:
    by_name: dict[str, set[str]] = {}
    for label in graph.defined:
        by_name.setdefault(short(label), set()).add(label)
    edges = {
        caller: {target for name in names for target in by_name.get(name, ())}
        for caller, names in graph.refs.items()
    }
    for label in graph.defined:
        edges.setdefault(label, set())
    edges.setdefault(graph.top, set())
    callers = list(callers)
    opaque = ", ".join(sorted(graph.opaque))
    # A path from the file's own top-level code is the one shown; a function reached only as
    # something other files may call says so.
    from_top = reach(edges, [graph.top], callers, opaque=opaque,
                     roots_described="the file's top-level code")  # fmt: skip
    outside = reach(
        edges, [graph.top, *sorted(graph.roots)], callers, opaque=opaque,
        roots_described="the file's top-level code or anything callable from outside it",
    )  # fmt: skip
    out: dict[str, Reach] = {}
    for caller in callers:
        if from_top[caller].state == YES:
            out[caller] = from_top[caller]
        elif outside[caller].state == YES:
            out[caller] = Reach(YES, outside[caller].basis.replace(
                "reached: ", "callable from another file: ", 1))  # fmt: skip
        else:
            out[caller] = outside[caller]
    return out
