"""The `--ghidra` pass for a C binary end to end, without Ghidra: the runner returns recorded facts.

Checked around the engine: which native files get a run and with which caller list, what a
skipped or library-only binary leaves in coverage, and how C parameters reach the CBOM in the
same shape as Go's. The engine itself is measured by crypto-bench/studies/cparams.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.emit import emit_cbom
from cbom_binary_scanner._internal.params.c_api import CImports
from cbom_binary_scanner._internal.params.c_constants_generated import HEADER_CONSTANTS
from cbom_binary_scanner._internal.params.ghidra_runner import GhidraOptions, GhidraRun

_ELF = Path(__file__).resolve().parents[2] / "fixtures" / "native" / "openssl_tls_x86_64"
_LOGGER = logging.getLogger("test")

# What CryptoFacts.java reports for the fixture (c05_tls, stripped): its TLS settings.
_FACTS: tuple[dict[str, object], ...] = (
    {"caller": "FUN_00101200", "callee": "SSL_CTX_new", "address": "00101210",
     "args": [[{"fn": "TLS_client_method"}]]},
    {"caller": "FUN_00101200", "callee": "SSL_CTX_ctrl", "address": "00101220",
     "args": [[{"fn": "SSL_CTX_new"}],
              [{"int": HEADER_CONSTANTS["SSL_CTRL_SET_MIN_PROTO_VERSION"]}],
              [{"int": 0x0303}], [{"int": 0}]]},
    {"caller": "FUN_00101200", "callee": "SSL_CTX_set_cipher_list", "address": "00101230",
     "args": [[{"fn": "SSL_CTX_new"}], [{"str": "HIGH:!aNULL:!MD5"}]]},
    {"caller": "FUN_00101200", "callee": "SSL_CTX_ctrl", "address": "00101240",
     "args": [[{"fn": "SSL_CTX_new"}], [{"int": 77777}], [{"int": 0}], [{"int": 0}]]},
    {"caller": "FUN_00101200", "callee": "SSL_CTX_set_verify", "address": "00101250",
     "args": [[{"fn": "SSL_CTX_new"}], [{"int": 1}], [{"int": 0}]]},
)  # fmt: skip


def _scan(ghidra: GhidraOptions | None) -> Any:
    return pipeline.scan_artifact(
        _ELF, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory, ghidra=ghidra
    )


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> list[GhidraOptions]:
    calls: list[GhidraOptions] = []

    def fake(binary: Path, options: GhidraOptions) -> GhidraRun:
        calls.append(options)
        return GhidraRun("ok", 1.0, facts=_FACTS)

    monkeypatch.setattr(pipeline, "run_ghidra", fake)
    return calls


def test_without_the_flag_nothing_runs_and_coverage_says_so(recorded: list[GhidraOptions]) -> None:
    result = _scan(None)
    assert recorded == [] and result.parameters == ()
    assert {
        "flag": "parametersNotAnalyzed",
        "detail": f"{_ELF.name}: call-site parameters need --ghidra",
    } in [c.to_dict() for c in result.coverage]


def test_with_the_flag_c_parameters_reach_the_cbom(
    recorded: list[GhidraOptions], tmp_path: Path
) -> None:
    result = _scan(GhidraOptions(cache_dir=tmp_path))
    (options,) = recorded
    assert options.callers.startswith("@callers-of-file:")
    listed = Path(options.callers.split(":", 1)[1]).read_text(encoding="utf-8").split()
    assert {"SSL_CTX_ctrl", "SSL_CTX_set_cipher_list", "EVP_EncryptInit_ex"} <= set(listed)

    (report,) = result.parameters
    assert (report.language, report.status, report.go_release) == ("c", "ok", "")
    # Neither the unknown ctrl code (plumbing) nor SSL_CTX_set_verify (no parameter) is a gap.
    assert report.unclassified == ()

    internal: Any = emit_cbom(result).internal
    sites = [s for c in internal["components"] for s in c.get("call_sites", [])]
    sites += internal["unmatched_call_sites"]
    by_api = {(s["api"], s["address"]): s for s in sites}
    version = by_api[("SSL_CTX_ctrl", "00101220")]
    assert version["rule"] == "openssl.SSL_CTX_set_min_proto_version.via.SSL_CTX_ctrl"
    assert version["parameters"]["tls_versions"]["values"] == ["TLS 1.2"]
    ciphers = by_api[("SSL_CTX_set_cipher_list", "00101230")]
    assert ciphers["parameters"]["cipher_suites"] == {
        "describes": "TLS cipher suites allowed",
        "values": ["HIGH:!aNULL:!MD5"],
        "unit": "",
        "exact": True,
        "source": "argument",
    }
    assert by_api[("SSL_CTX_new", "00101210")]["algorithm"] == "TLS"


def test_a_binary_that_only_defines_the_api_is_not_analysed(
    recorded: list[GhidraOptions], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        pipeline, "c_crypto_imports", lambda data: CImports(frozenset(), frozenset({"EVP_sha256"}))
    )
    result = _scan(GhidraOptions(cache_dir=tmp_path))
    assert recorded == [] and result.parameters == ()
    (record,) = [
        c.to_dict() for c in result.coverage if c.to_dict()["flag"] == "parametersNotAnalyzed"
    ]
    assert "defines the C crypto API but imports none of it" in record["detail"]


def test_a_failed_run_is_a_coverage_gap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        pipeline, "run_ghidra", lambda binary, options: GhidraRun("timeout", 9.0, "stopped")
    )
    result = _scan(GhidraOptions(cache_dir=tmp_path))
    (report,) = result.parameters
    assert (report.language, report.status, report.findings) == ("c", "timeout", ())
    assert {"flag": "parameterAnalysisFailed", "detail": f"{_ELF.name}: stopped"} in [
        c.to_dict() for c in result.coverage
    ]
