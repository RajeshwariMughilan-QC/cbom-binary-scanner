"""Whether a call site's function is reached from the program's entry points (dossier 0027).

One model for every language: a call graph (function -> functions it may transfer control to),
the roots an artifact of that kind starts from, and what the program does that a static graph
cannot see through (reflection, `eval`, dynamic loading: "opaque" features). Each language builds
the graph from what it already reads -- Ghidra's call graph for compiled code, the bytecode for
JVM / .NET / Python -- and asks this module about the functions its call sites sit in.

A verdict is never stronger than the analysis behind it:

- `yes`: a path from a root exists; the basis shows it.
- `no`: the graph is complete for this artifact, nothing opaque is used, and no path exists.
- `unknown`: no graph, the function is not in it, or an opaque feature means "no path found" is
  not proof (dossier 0018, "Open problems"; 0027 section 7). This is also the default for every
  call site of a language whose graph is not built (and for compiled code without `--ghidra`).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

YES = "yes"
NO = "no"
UNKNOWN = "unknown"
NOT_ANALYSED = "reachability not analysed for this file"
_SHOWN_PATH = 6  # functions printed in a basis; longer paths are elided in the middle


@dataclass(frozen=True)
class Reach:
    state: str  # YES / NO / UNKNOWN
    basis: str


def _path(parent: Mapping[str, str | None], node: str) -> list[str]:
    out = [node]
    while (step := parent.get(out[-1])) is not None:
        out.append(step)
    return out[::-1]


def _show(path: list[str]) -> str:
    if len(path) > _SHOWN_PATH:
        path = [*path[:2], f"... {len(path) - 4} more ...", *path[-2:]]
    return " -> ".join(path)


def reach(
    edges: Mapping[str, Iterable[str]],
    roots: Iterable[str],
    callers: Iterable[str],
    *,
    opaque: str = "",
    roots_described: str = "the entry points",
) -> dict[str, Reach]:
    """A verdict for each of `callers` (the functions the call sites are in).

    `edges` must be complete for the artifact for a `no` to mean anything; `opaque` names the
    features that make it incomplete (empty when there are none)."""
    parent: dict[str, str | None] = {}
    queue: deque[str] = deque()
    for root in roots:
        if root not in parent:
            parent[root] = None
            queue.append(root)
    while queue:
        node = queue.popleft()
        for target in edges.get(node, ()):
            if target not in parent:
                parent[target] = node
                queue.append(target)
    known = set(edges) | {t for targets in edges.values() for t in targets} | set(parent)
    out: dict[str, Reach] = {}
    for caller in callers:
        if caller in parent:
            out[caller] = Reach(YES, f"reached: {_show(_path(parent, caller))}")
        elif opaque:
            out[caller] = Reach(
                UNKNOWN,
                f"no path from {roots_described} found; not proven unreachable: {opaque}",
            )
        elif caller not in known:
            out[caller] = Reach(UNKNOWN, "the function is not in the call graph")
        else:
            out[caller] = Reach(NO, f"no path from {roots_described}")
    return out


def summarise(states: Iterable[str]) -> str | None:
    """A component's reach from its call sites': `yes` if any is reached, `no` if all are
    proven unreached, else `unknown`; None without call sites."""
    seen = set(states)
    if not seen:
        return None
    if YES in seen:
        return YES
    return NO if seen == {NO} else UNKNOWN
