"""`cbom-wizard` — scan by answering a few questions, get a readable report.

Asks what to scan (a file, or a folder whose files are each scanned), whether
the report should be detailed, and whether to also save CycloneDX CBOM JSON.
Every question has a default (press Enter). The same choices can be given as
flags, which skips the questions:

    cbom-wizard                                  # interactive
    cbom-wizard app.jar                          # defaults, no questions
    cbom-wizard C:\\builds --summary --cbom --out report.txt
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.emit import emit_cbom
from cbom_binary_scanner._internal.pipeline import scan_artifact
from cbom_binary_scanner._internal.report import ScannedArtifact, render_report

Ask = Callable[[str], str]


def _tool_version() -> str:
    try:
        return version("cbom-binary-scanner")
    except PackageNotFoundError:
        return "unknown"


def _ask(ask: Ask, question: str, default: str) -> str:
    answer = ask(f"{question} [{default}]: ").strip().strip('"')
    return answer or default


def _ask_yes(ask: Ask, question: str, default: bool) -> bool:
    answer = ask(f"{question} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not answer else answer.startswith("y")


def _targets(path: Path, recursive: bool) -> list[Path]:
    if path.is_file():
        return [path]
    pattern = "**/*" if recursive else "*"
    return sorted(p for p in path.glob(pattern) if p.is_file())


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cbom-wizard",
        description="Scan files for cryptography and write a readable text report.",
    )
    parser.add_argument("target", nargs="?", type=Path, help="file or folder to scan")
    parser.add_argument(
        "--out", type=Path, help="report file (default: <target>-crypto-report.txt)"
    )
    parser.add_argument(
        "--summary", action="store_true", help="short report: no locations or notes"
    )
    parser.add_argument("--cbom", action="store_true", help="also save CycloneDX 1.6 CBOM JSON")
    parser.add_argument("--recursive", action="store_true", help="include sub-folders")
    return parser


def run(argv: list[str] | None = None, ask: Ask = input, say: Callable[[str], None] = print) -> int:
    args = _build_parser().parse_args(argv)
    interactive = args.target is None

    say("cbom-wizard - cryptography scanner\n")
    target = Path(_ask(ask, "File or folder to scan", ".")) if interactive else args.target
    if not target.exists():
        say(f"Not found: {target}")
        return 2
    recursive = args.recursive
    if interactive and target.is_dir():
        recursive = _ask_yes(ask, "Include sub-folders?", False)
    files = _targets(target, recursive)
    if not files:
        say(f"No files to scan in {target}")
        return 2

    default_out = (target.parent if target.is_file() else target) / (
        f"{target.stem or 'scan'}-crypto-report.txt"
    )
    if interactive:
        detailed = _ask_yes(ask, "Detailed report (every location and note)?", True)
        save_cbom = _ask_yes(ask, "Also save CycloneDX CBOM JSON?", False)
        out = Path(_ask(ask, "Save report to", str(default_out)))
    else:
        detailed, save_cbom, out = not args.summary, args.cbom, args.out or default_out

    logging.basicConfig(level=logging.ERROR, stream=sys.stderr)
    logger = logging.getLogger("cbom-wizard")
    scanned: list[ScannedArtifact] = []
    cboms: dict[str, object] = {}
    for i, path in enumerate(files, 1):
        if path.resolve() == out.resolve():
            continue  # never scan our own previous report
        say(f"[{i}/{len(files)}] scanning {path} ...")
        try:
            result = scan_artifact(
                path, logger=logger, temp_dir_factory=tempfile.TemporaryDirectory
            )
        except Exception as error:  # one unreadable file must not lose the rest
            scanned.append(
                ScannedArtifact(str(path), None, error=f"{type(error).__name__}: {error}")
            )
            continue
        document = build_cbom_ir(result)
        scanned.append(ScannedArtifact(str(path), document, files_scanned=result.files_scanned))
        say(f"        {len(document.components)} finding(s)")
        if save_cbom:
            cboms[str(path)] = emit_cbom(result).cyclonedx_1_6

    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    report = render_report(
        scanned, generated_at=generated_at, tool_version=_tool_version(), detailed=detailed
    )
    out.write_text(report, encoding="utf-8")
    say(f"\nReport written: {out}")
    if save_cbom:
        cbom_path = out.with_suffix(".cbom.json")
        payload = next(iter(cboms.values())) if len(cboms) == 1 else cboms
        cbom_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        say(f"CBOM written:   {cbom_path}")
    return 0


def main() -> None:  # pragma: no cover - console entry point
    try:
        raise SystemExit(run())
    except KeyboardInterrupt:
        print("\ncancelled")
        raise SystemExit(130) from None
