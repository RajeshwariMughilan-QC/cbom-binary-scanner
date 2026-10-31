"""`cbom-scan` CLI tests.

Checks what scripts rely on: the document goes to stdout and diagnostics to
stderr; no crypto found exits 0; an unreadable artifact exits 2.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.cli import main

_JVM_FIXTURE = Path(__file__).parent.parent / "fixtures" / "jvm"


def _an_artifact(tmp_path: Path) -> Path:
    """A small file to scan; content does not matter here."""
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"\x7fELF" + b"\x00" * 512 + b"AES_set_encrypt_key\x00")
    return artifact


def test_a_missing_artifact_exits_two_and_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(tmp_path / "nope.bin")])

    assert code == 2
    assert "not a readable file" in capsys.readouterr().err


def test_finding_no_cryptography_is_a_result_not_a_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Finding no cryptography exits 0 (2 is only for unreadable input)."""
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"\x00" * 64)

    code = main([str(empty), "--quiet"])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["bomFormat"] == "CycloneDX"


@pytest.mark.parametrize(("flag", "expected"), [("1.7", "1.7"), ("1.6", "1.6")])
def test_each_cyclonedx_version_is_selectable(
    flag: str, expected: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(_an_artifact(tmp_path)), "--format", flag, "--quiet"])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["specVersion"] == expected


def test_the_internal_format_is_available(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--format internal` is available."""
    code = main([str(_an_artifact(tmp_path)), "--format", "internal", "--quiet"])

    assert code == 0
    assert "specVersion" not in json.loads(capsys.readouterr().out)


def test_the_summary_is_human_readable_and_not_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(_an_artifact(tmp_path)), "--format", "summary", "--quiet"])

    out = capsys.readouterr().out
    assert code == 0
    assert "crypto assets:" in out
    with pytest.raises(json.JSONDecodeError):
        json.loads(out)


def test_the_summary_reports_coverage_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The summary lists coverage flags."""
    code = main([str(_an_artifact(tmp_path)), "--format", "summary", "--quiet"])

    assert code == 0
    assert "coverage flags" in capsys.readouterr().out


def test_output_can_be_written_to_a_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "out.cdx.json"

    code = main([str(_an_artifact(tmp_path)), "-o", str(destination), "--quiet"])

    assert code == 0
    assert capsys.readouterr().out == ""  # nothing on stdout when redirected
    assert json.loads(destination.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"


def test_serial_and_timestamp_make_output_reproducible(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pinned serial and timestamp give byte-identical output."""
    artifact = _an_artifact(tmp_path)
    fixed = [
        "--serial-number",
        "00000000-0000-0000-0000-000000000000",
        "--timestamp",
        "2026-09-27T00:00:00Z",
        "--quiet",
    ]

    main([str(artifact), *fixed])
    first = capsys.readouterr().out
    main([str(artifact), *fixed])
    second = capsys.readouterr().out

    assert first == second
    assert "00000000-0000-0000-0000-000000000000" in first


def test_diagnostics_go_to_stderr_so_stdout_stays_parseable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Progress logs go to stderr, not into the document."""
    code = main([str(_an_artifact(tmp_path))])

    captured = capsys.readouterr()
    assert code == 0
    json.loads(captured.out)  # would raise if a log line leaked into stdout


def test_max_depth_is_accepted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main([str(_an_artifact(tmp_path)), "--max-depth", "2", "--quiet"])

    assert code == 0
    capsys.readouterr()


def test_preflight_option_prints_capabilities_manifest_and_exits_zero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["--preflight"])

    assert code == 0
    output = json.loads(capsys.readouterr().out)
    assert "engines" in output
    assert "all_extras_available" in output
    assert any(engine["name"] == "defusedxml" for engine in output["engines"])
