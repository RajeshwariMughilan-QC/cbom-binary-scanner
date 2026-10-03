from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from cbom_binary_scanner._internal import wizard
from cbom_binary_scanner._internal.cbom.ir import CbomDocument
from cbom_binary_scanner._internal.report import ScannedArtifact, render_report

_CERT = Path(__file__).parent.parent / "fixtures" / "artifact_config" / "self_signed_cert.pem"


def _answers(*replies: str) -> Iterator[str]:
    yield from replies


def test_interactive_answers_drive_the_scan_and_the_report(tmp_path: Path) -> None:
    target = tmp_path / "cert.pem"
    shutil.copy(_CERT, target)
    out = tmp_path / "report.txt"
    replies = _answers(str(target), "", "y", str(out))  # detailed=default, cbom=yes
    said: list[str] = []

    code = wizard.run([], ask=lambda _q: next(replies), say=said.append)

    assert code == 0
    report = out.read_text(encoding="utf-8")
    assert "CRYPTOGRAPHY SCAN REPORT" in report
    assert "O=TestOrg,CN=test.example.com" in report
    assert "HOW TO READ THIS" in report
    cbom = json.loads(out.with_suffix(".cbom.json").read_text(encoding="utf-8"))
    assert cbom["bomFormat"] == "CycloneDX"


def test_flags_skip_the_questions_and_scan_a_folder(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    shutil.copy(_CERT, tmp_path / "a.pem")
    shutil.copy(_CERT, tmp_path / "sub" / "b.pem")
    out = tmp_path / "r.txt"

    def no_questions(_q: str) -> str:
        raise AssertionError("asked a question in flag mode")

    code = wizard.run(
        [str(tmp_path), "--recursive", "--summary", "--out", str(out)],
        ask=no_questions,
        say=lambda _s: None,
    )

    assert code == 0
    report = out.read_text(encoding="utf-8")
    assert "Artifacts : 2" in report
    assert "SCAN NOTES" not in report  # --summary leaves out locations and notes


def test_a_missing_target_is_reported_not_raised(tmp_path: Path) -> None:
    said: list[str] = []
    assert wizard.run([str(tmp_path / "nope")], say=said.append) == 2
    assert any("Not found" in s for s in said)


def test_an_empty_folder_is_reported(tmp_path: Path) -> None:
    assert wizard.run([str(tmp_path)], say=lambda _s: None) == 2


def test_one_failing_file_does_not_lose_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shutil.copy(_CERT, tmp_path / "good.pem")
    (tmp_path / "bad.bin").write_bytes(b"x")
    from cbom_binary_scanner._internal.pipeline import scan_artifact as real

    def flaky(path: Path, **kwargs: object) -> object:
        if path.name == "bad.bin":
            raise ValueError("boom")
        return real(path, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(wizard, "scan_artifact", flaky)
    out = tmp_path / "r.txt"
    assert wizard.run([str(tmp_path), "--out", str(out)], say=lambda _s: None) == 0
    report = out.read_text(encoding="utf-8")
    assert "Could not be scanned: ValueError: boom" in report
    assert "O=TestOrg,CN=test.example.com" in report


def test_render_report_with_no_findings() -> None:
    text = render_report(
        [ScannedArtifact("empty.bin", CbomDocument(components=()), files_scanned=1)],
        generated_at="2026-01-01 00:00 UTC",
        tool_version="test",
    )
    assert "No cryptography found." in text
