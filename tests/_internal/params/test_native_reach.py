"""Compiled code's call-site reachability from a ReachGraph.java export (params/native_reach.py,
dossier 0027 R2 / R5). Measured against execution in crypto-bench/studies/nativereach."""

from __future__ import annotations

from cbom_binary_scanner._internal.params.native_reach import native_reach


def _graph(
    names: list[str],
    edges: list[tuple[str, str]],
    roots: list[str],
    imports: dict[str, list[str]] | None = None,
) -> dict[str, object]:
    index = {n: i for i, n in enumerate(names)}
    return {
        "functions": names,
        "edges": [[index[a], index[b]] for a, b in edges],
        "roots": [index[r] for r in roots],
        "imports": {str(index[f]): called for f, called in (imports or {}).items()},
    }


def test_a_function_with_no_edges_at_all_is_proven_unreached() -> None:
    graph = _graph(
        ["_start", "main", "used", "never_called"],
        [("_start", "main"), ("main", "used")],
        ["_start"],
    )
    v = native_reach(graph, ["used", "never_called"], "c")
    assert v["used"].state == "yes" and v["used"].basis == "reached: _start -> main -> used"
    assert v["never_called"].state == "no"


def test_go_package_initialisers_are_roots() -> None:
    graph = _graph(["main.main", "main.init.0", "main.init.0.func1", "main.dead"],
                   [("main.init.0", "main.init.0.func1")], [])  # fmt: skip
    v = native_reach(graph, ["main.init.0.func1", "main.dead"], "go")
    assert v["main.init.0.func1"].state == "yes"
    assert v["main.dead"].state == "no"


def test_dlsym_in_reached_code_makes_no_path_unknown() -> None:
    graph = _graph(["_start", "main", "by_name"], [("_start", "main")], ["_start"],
                   imports={"main": ["dlsym", "printf"]})  # fmt: skip
    v = native_reach(graph, ["by_name"], "c")
    assert v["by_name"].state == "unknown"
    assert "dlsym" in v["by_name"].basis


def test_go_reflection_in_reached_code_makes_no_path_unknown() -> None:
    graph = _graph(["main.main", "reflect.Value.Call", "main.T.B"],
                   [("main.main", "reflect.Value.Call")], [])  # fmt: skip
    assert native_reach(graph, ["main.T.B"], "go")["main.T.B"].state == "unknown"


def test_an_unreadable_export_gives_unknown() -> None:
    assert native_reach({"functions": "x"}, ["f"], "c")["f"].state == "unknown"
