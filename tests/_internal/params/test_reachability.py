"""The reachability model shared by every language (params/reachability.py, dossier 0027)."""

from __future__ import annotations

from cbom_binary_scanner._internal.params.reachability import NO, UNKNOWN, YES, reach, summarise

GRAPH = {
    "main": ["parse", "encrypt"],
    "encrypt": ["aes_helper"],
    "dead_helper": ["md5_helper"],  # nothing calls dead_helper
}


def test_a_reached_caller_shows_its_path() -> None:
    verdict = reach(GRAPH, ["main"], ["aes_helper"])["aes_helper"]
    assert verdict.state == YES
    assert verdict.basis == "reached: main -> encrypt -> aes_helper"


def test_a_complete_graph_proves_an_unreached_caller() -> None:
    assert reach(GRAPH, ["main"], ["md5_helper"])["md5_helper"].state == NO


def test_opaque_features_make_no_path_unknown_not_no() -> None:
    verdicts = reach(GRAPH, ["main"], ["md5_helper"], opaque="the program calls getattr")
    verdict = verdicts["md5_helper"]
    assert verdict.state == UNKNOWN
    assert "not proven unreachable: the program calls getattr" in verdict.basis


def test_a_function_outside_the_graph_is_unknown() -> None:
    assert reach(GRAPH, ["main"], ["elsewhere"])["elsewhere"].state == UNKNOWN


def test_every_root_counts_and_cycles_terminate() -> None:
    graph = {"a": ["b"], "b": ["a", "c"], "init": ["d"]}
    verdicts = reach(graph, ["a", "init"], ["c", "d"])
    assert verdicts["c"].state == YES and verdicts["d"].state == YES


def test_long_paths_are_shortened_in_the_basis() -> None:
    chain = {f"f{i}": [f"f{i + 1}"] for i in range(10)}
    basis = reach(chain, ["f0"], ["f10"])["f10"].basis
    assert basis == "reached: f0 -> f1 -> ... 7 more ... -> f9 -> f10"


def test_a_component_is_reached_if_any_call_site_is() -> None:
    assert summarise([NO, YES]) == YES
    assert summarise([NO, NO]) == NO
    assert summarise([NO, UNKNOWN]) == UNKNOWN
    assert summarise([]) is None
