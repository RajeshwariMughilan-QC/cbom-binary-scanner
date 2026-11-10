"""Reachability of compiled code's call sites from Ghidra's call graph (dossier 0027, R2 / R5).

`ghidra/ReachGraph.java` exports, in the same headless session as the parameter facts, every
function, its edges (calls, taken addresses, pointers inside the data objects it references,
two levels) and the roots the binary format defines (program entry, exports, TLS callbacks,
initialisation tables). This module adds what a language defines on top:

- Go: `main.main` and every package initialiser (`pkg.init`, `pkg.init.N` -- the Go
  specification, "Package initialization"; the names Ghidra's Go analyzer gives), as dossier
  0018 measured: without the `init` roots, registry dispatch (`crypto.RegisterHash`) is missed.

and what makes "no path" unprovable:

- native code that calls `dlopen` / `dlsym` / `GetProcAddress` / `LoadLibrary*` (POSIX
  `dlsym`, Win32 `GetProcAddress`: code reached by a name chosen at run time);
- Go code that calls `reflect.Value.Call` / `CallSlice` / `Method` / `MethodByName` (dossier
  0018, "Open problems": the linker itself gives up on these).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from cbom_binary_scanner._internal.params.reachability import Reach, reach

_GO_INIT = re.compile(r"^[\w./-]+\.init(\.\d+)?$")
_NATIVE_DYNAMIC = re.compile(
    r"^_*(dlopen|dlsym|dlvsym|dlmopen|GetProcAddress|LoadLibrary(Ex)?[AW]?|LdrLoadDll)(@.*)?$"
)
_GO_DYNAMIC = frozenset(
    {
        "reflect.Value.Call",
        "reflect.Value.CallSlice",
        "reflect.Value.Method",
        "reflect.Value.MethodByName",
    }
)


def native_reach(
    graph: Mapping[str, object], callers: Iterable[str], language: str
) -> dict[str, Reach]:
    """Verdicts for the callers (Ghidra function names) of one binary's call sites."""
    raw_names, raw_edges = graph.get("functions"), graph.get("edges")
    raw_roots, raw_imports = graph.get("roots"), graph.get("imports")
    if not (isinstance(raw_names, list) and isinstance(raw_edges, list)):
        return {c: Reach("unknown", "the call graph export is unreadable") for c in callers}
    names = [str(n) for n in raw_names]
    # Every function is a node: one with no edges at all (it calls only imports and nothing calls
    # it) is proven unreached, not "not in the graph" (nativereach n01, 2026-11-10).
    edges: dict[str, list[str]] = {n: [] for n in names}
    for pair in raw_edges:
        a, b = int(pair[0]), int(pair[1])
        edges.setdefault(names[a], []).append(names[b])
    roots = [names[int(i)] for i in raw_roots] if isinstance(raw_roots, list) else []
    described = "the program's entry points"
    if language == "go":
        roots += [n for n in names if n == "main.main" or _GO_INIT.match(n)]
        described = "main.main and the package initialisers"
    imports: dict[str, list[str]] = {}
    if isinstance(raw_imports, dict):
        for i, called in raw_imports.items():
            imports[names[int(i)]] = [str(c) for c in called] if isinstance(called, list) else []
    reached: set[str] = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node not in reached:
            reached.add(node)
            stack.extend(edges.get(node, ()))
    dynamic = sorted(
        {name for name in reached if name in _GO_DYNAMIC}
        | {i for name in reached for i in imports.get(name, ()) if _NATIVE_DYNAMIC.match(i)}
    )
    opaque = ""
    if dynamic:
        more = f" and {len(dynamic) - 3} more" if len(dynamic) > 3 else ""
        opaque = "reached code calls by a run-time name: " + ", ".join(dynamic[:3]) + more
    if not roots:
        return {c: Reach("unknown", "no entry point found in the binary") for c in callers}
    return reach(edges, roots, callers, opaque=opaque, roots_described=described)
