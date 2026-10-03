"""The frozen W0 benchmark: its inputs list, its ground truth, and the
scoring rules that turn them into recall, junk and false attributions."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH = REPO_ROOT / "corpus" / "benchmark"


def _load() -> Any:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    path = REPO_ROOT / "scripts" / "benchmark.py"
    spec = importlib.util.spec_from_file_location("benchmark_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_every_fixture_truth_names_a_checked_in_input() -> None:
    truth = json.loads((BENCH / "fixture_reference.json").read_text(encoding="utf-8"))
    inputs = {e["path"] for e in json.loads((BENCH / "inputs.json").read_text())["inputs"]}
    for rel, entry in truth["artifacts"].items():
        assert (REPO_ROOT / rel).is_file(), rel
        assert rel in inputs, rel
        for finding in entry["findings"]:
            assert finding["confidence"] in {"certain", "likely", "weak"}
            assert finding["evidence"]


def test_every_native_reference_artifact_is_a_benchmark_input() -> None:
    truth = json.loads((BENCH / "native_reference.json").read_text(encoding="utf-8"))
    inputs = {e["path"] for e in json.loads((BENCH / "inputs.json").read_text())["inputs"]}
    assert {f"corpus/build/{rel}" for rel in truth["artifacts"]} <= inputs


def test_parameters_are_part_of_the_truth_key() -> None:
    bench = _load()
    rsa_1024 = {"algorithm": "RSA", "key_size": 1024}
    rsa_4096 = {"algorithm": "RSA", "key_size": 4096}
    assert bench._truth_key(rsa_1024, False) != bench._truth_key(rsa_4096, False)
    p256 = {"algorithm": "EC", "curve": "prime256v1"}
    assert bench._truth_key(p256, False) == bench._truth_key({**p256, "curve": "nistP256"}, False)


def test_found_keys_carry_mode_key_size_and_protocol_version() -> None:
    bench = _load()
    evidence = [
        {"hypothesis": {"kind": "algorithm", "name": "AES"}, "parameters": {"mode": "CBC"}},
        {"hypothesis": {"kind": "algorithm", "name": "RSA"}, "parameters": {"key_size": 1024}},
        {"hypothesis": {"kind": "protocol", "protocol_type": "tls", "version": "1.0"}},
    ]
    found = bench._found_keys(evidence, False)
    assert {"aescbc", "rsa#1024", "tlsv1"} <= found


def test_a_key_size_and_mode_do_not_make_a_name_junk() -> None:
    bench = _load()
    known = {"aes"}
    assert bench._is_known("aes-256-gcm", known)
    assert not bench._is_known("SunX509", known)


def test_library_attribution_checks_name_and_pinned_version() -> None:
    bench = _load()
    assert bench._library_matches("LibTomCrypt 1.18.2", "libtomcrypt", "1.18.2")
    assert not bench._library_matches("BoringSSL (unknown version)", "aws-lc", "5.10.0")
    assert not bench._library_matches("Nettle 1.3", "nettle", "3.10.2")


def test_an_unknown_version_is_not_a_false_attribution() -> None:
    bench = _load()
    assert bench._library_matches("Nettle (unknown version)", "nettle", "3.10.2")
