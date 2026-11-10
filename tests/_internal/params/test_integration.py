"""The `--ghidra` pass end to end, without Ghidra: the runner is replaced by recorded facts.

What is checked is everything around the engine -- which files get a run, what a failed or
skipped run leaves in coverage, how parameters reach components, the document-level extras and
the CLI summary. The engine itself is measured on real binaries by crypto-bench/studies/goparams.
"""

from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.emit import emit_cbom
from cbom_binary_scanner._internal.cli import main
from cbom_binary_scanner._internal.params.ghidra_runner import GhidraOptions, GhidraRun, run_ghidra

_GO = (
    Path(__file__).resolve().parents[2] / "fixtures" / "native" / "go115_ptrinfo_windows_amd64.exe"
)
_LOGGER = logging.getLogger("test")

# What CryptoFacts.java would report for a program that makes an RSA-3072 key, configures TLS,
# and calls an API no rule covers.
_FACTS: tuple[dict[str, object], ...] = (
    {"caller": "main.main", "callee": "crypto/rsa.GenerateKey", "address": "004d03f0",
     "args": [[{"sym": "crypto/rand.Reader"}], [{"int": 3072}]]},
    {"caller": "main.main", "struct": "crypto/tls.Config", "address": "004d0600",
     "fields": {"MinVersion": [{"int": 772}]}},
    {"caller": "main.main", "callee": "golang.org/x/crypto/salsa20.XORKeyStream",
     "address": "004d0700", "args": [[{"len": 32}]]},
)  # fmt: skip


def _scan(ghidra: GhidraOptions | None) -> Any:
    return pipeline.scan_artifact(
        _GO, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory, ghidra=ghidra
    )


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    calls: list[Path] = []

    def fake(binary: Path, options: GhidraOptions) -> GhidraRun:
        calls.append(binary)
        return GhidraRun("ok", 1.0, facts=_FACTS)

    monkeypatch.setattr(pipeline, "run_ghidra", fake)
    return calls


def test_without_the_flag_nothing_runs_and_coverage_says_so(recorded: list[Path]) -> None:
    result = _scan(None)
    assert recorded == [] and result.parameters == ()
    flags = [c.to_dict() for c in result.coverage]
    assert {
        "flag": "parametersNotAnalyzed",
        "detail": f"{_GO.name}: call-site parameters need --ghidra",
    } in flags


def test_with_the_flag_parameters_reach_components_and_extras(recorded: list[Path]) -> None:
    result = _scan(GhidraOptions())
    assert len(recorded) == 1
    (report,) = result.parameters
    assert report.status == "ok" and report.go_release == "go1.15"
    internal: Any = emit_cbom(result).internal
    rsa = [c for c in internal["components"] if str(c["name"]).upper().startswith("RSA")]
    unmatched = internal["unmatched_call_sites"]
    # On the RSA component if the static scan found one; otherwise kept at document level.
    sites = [s for c in rsa for s in c["call_sites"]] or unmatched
    (keygen,) = [s for s in sites if s["api"] == "crypto/rsa.GenerateKey"]
    assert keygen["parameters"]["key_size"] == {
        "describes": "size of the key",
        "values": [3072], "unit": "bits", "exact": True, "source": "argument"
    }  # fmt: skip
    assert keygen["caller"] == "main.main" and keygen["address"] == "004d03f0"
    # one call site goes to one component
    assert sum(s["api"] == "crypto/rsa.GenerateKey" for c in rsa for s in c["call_sites"]) <= 1
    if rsa and rsa[0]["call_sites"]:
        assert rsa[0]["parameter_summary"]["key_size"] == "3072 bits"
        assert rsa[0]["parameter_set_identifier"] == "3072"
    (tls,) = [s for s in unmatched if s["api"] == "crypto/tls.Config"]
    assert tls["parameters"]["tls_versions"]["values"] == ["TLS 1.3"]
    (gap,) = internal["unclassified_crypto_calls"]
    assert gap["api"] == "golang.org/x/crypto/salsa20.XORKeyStream"
    assert internal["parameter_runs"][0]["status"] == "ok"
    document: Any = emit_cbom(result).cyclonedx_1_7
    properties = document["metadata"]["properties"]
    names = {p["name"] for p in properties}
    assert {"cbom:parameter_run", "cbom:unclassified_crypto_call"} <= names


def test_a_run_that_cannot_happen_is_a_coverage_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        pipeline, "run_ghidra", lambda b, o: GhidraRun("not_found", 0.0, "Ghidra not found")
    )
    result = _scan(GhidraOptions())
    assert result.parameters[0].status == "not_found"
    assert {"flag": "parameterAnalysisFailed", "detail": f"{_GO.name}: Ghidra not found"} in [
        c.to_dict() for c in result.coverage
    ]
    internal: Any = emit_cbom(result).internal
    assert internal["aggregate"] == "incomplete"


def test_the_runner_reports_a_missing_ghidra(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("GHIDRA_HOME", raising=False)
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    run = run_ghidra(_GO, GhidraOptions(home=tmp_path / "nowhere", cache_dir=tmp_path))
    assert run.status == "not_found" and "GHIDRA_HOME" in run.detail


def test_the_runner_serves_a_cached_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import hashlib

    from cbom_binary_scanner._internal.params import ghidra_runner

    home = tmp_path / "ghidra"
    (home / "support").mkdir(parents=True)
    options = GhidraOptions(home=home, cache_dir=tmp_path / "cache")
    digest = hashlib.sha256(_GO.read_bytes()).hexdigest()
    key = f"{digest}-{ghidra_runner.script_digest()}-{ghidra_runner._callers_key(options)}.jsonl"
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache" / key).write_text(json.dumps(_FACTS[0]) + "\n", encoding="utf-8")
    run = run_ghidra(_GO, options)
    assert run.status == "ok" and run.cached and run.facts[0]["callee"] == "crypto/rsa.GenerateKey"


def test_the_summary_prints_parameters(
    recorded: list[Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("cbom_binary_scanner._internal.cli.scan_artifact", pipeline.scan_artifact)
    assert main([str(_GO), "--ghidra", "--format", "summary", "-q"]) == 0
    out = capsys.readouterr().out
    assert "call-site parameters (ghidra" in out
    assert "RSA: key_size = 3072 bits" in out
    assert "no rule: golang.org/x/crypto/salsa20.XORKeyStream" in out
