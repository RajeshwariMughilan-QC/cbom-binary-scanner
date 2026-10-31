#!/usr/bin/env python3
"""Compare M4 results with cdxgen and cbomkit-theia on a fixture directory.

Development tool only: not part of the package or the pytest gate (ADR 0003).
Runs our `scan()`, then `cdxgen` and `cbomkit-theia` if available, and prints
what each found that the others did not (component level).

Findings:
- `cdxgen` runs via `npx` (12.8.4). Its crypto flag is `--include-crypto`.
  On loose cert/PKCS12/JKS files it reports no crypto assets: it detects
  crypto library dependencies in project manifests, not crypto files.
- `cbomkit-theia` (now github.com/cbomkit/cbomkit-theia) has no release
  binaries as of v1.1.2, and Docker was not running here, so it was not
  executed. The script still calls it when available.

Usage:
    python corpus/scripts/differential_check.py <fixture_dir> [--out-dir DIR]

Needs network on first `npx` run; optionally a `cbomkit-theia` binary or Docker.
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7

_LOGGER = logging.getLogger("differential_check")
_SERIAL = "00000000-0000-0000-0000-000000000000"
_TIMESTAMP = "2026-01-01T00:00:00Z"


@dataclass(frozen=True)
class ComponentSummary:
    """A coarse, tool-independent view of one crypto component, for diffing."""

    name: str
    asset_type: str | None
    subject_name: str | None
    algorithm: str | None


def _summaries_from_cyclonedx(document: dict[str, object]) -> list[ComponentSummary]:
    components = document.get("components")
    if not isinstance(components, list):
        return []
    summaries: list[ComponentSummary] = []
    for component in components:
        if not isinstance(component, dict):
            continue
        crypto_properties = component.get("cryptoProperties")
        asset_type = None
        subject_name = None
        algorithm = None
        if isinstance(crypto_properties, dict):
            asset_type = crypto_properties.get("assetType")
            cert_props = crypto_properties.get("certificateProperties")
            if isinstance(cert_props, dict):
                subject_name = cert_props.get("subjectName")
            algo_props = crypto_properties.get("algorithmProperties")
            if isinstance(algo_props, dict):
                algorithm = algo_props.get("primitive")
        name = component.get("name")
        summaries.append(
            ComponentSummary(
                name=str(name) if name is not None else "",
                asset_type=asset_type if isinstance(asset_type, str) else None,
                subject_name=subject_name if isinstance(subject_name, str) else None,
                algorithm=algorithm if isinstance(algorithm, str) else None,
            )
        )
    return summaries


def run_this_project(fixture_dir: Path) -> list[ComponentSummary]:
    """Scan each file directly in `fixture_dir` (not recursive) and union the components."""
    summaries: list[ComponentSummary] = []
    for path in sorted(fixture_dir.iterdir()):
        if not path.is_file():
            continue
        result = cbom_binary_scanner.scan(
            path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
        )
        doc = build_cbom_ir(result)
        output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
        summaries.extend(_summaries_from_cyclonedx(output))
    return summaries


def _run_cdxgen(fixture_dir: Path, out_dir: Path) -> list[ComponentSummary] | None:
    """Run cdxgen via `npx` with `--include-crypto`."""
    npx = shutil.which("npx")
    if npx is None:
        _LOGGER.warning("cdxgen skipped: no `npx` on PATH")
        return None
    out_file = out_dir / "cdxgen-bom.json"
    try:
        subprocess.run(  # noqa: S603 — fixed argv, no shell, developer-controlled tool invocation
            [
                npx,
                "--yes",
                "@cyclonedx/cdxgen",
                "-t",
                "generic",
                "--include-crypto",
                "-o",
                str(out_file),
                str(fixture_dir),
            ],
            check=False,
            capture_output=True,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _LOGGER.warning("cdxgen invocation failed: %s", exc)
        return None
    if not out_file.exists():
        _LOGGER.warning("cdxgen produced no output file — see module docstring's real finding")
        return None
    document = json.loads(out_file.read_text(encoding="utf-8"))
    return _summaries_from_cyclonedx(document)


def _run_cbomkit_theia(fixture_dir: Path, out_dir: Path) -> list[ComponentSummary] | None:
    """Run `cbomkit-theia` if it is on PATH."""
    binary = shutil.which("cbomkit-theia")
    if binary is None:
        _LOGGER.warning(
            "cbomkit-theia skipped: no binary on PATH (no release asset exists for this "
            "platform as of v1.1.2, and this environment's Docker daemon isn't running — "
            "see module docstring)"
        )
        return None
    out_file = out_dir / "cbomkit-theia-bom.json"
    try:
        subprocess.run(  # noqa: S603 — fixed argv, no shell, developer-controlled tool invocation
            [binary, "dir", str(fixture_dir), "-o", str(out_file)],
            check=False,
            capture_output=True,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _LOGGER.warning("cbomkit-theia invocation failed: %s", exc)
        return None
    if not out_file.exists():
        return None
    document = json.loads(out_file.read_text(encoding="utf-8"))
    return _summaries_from_cyclonedx(document)


def _print_diff(
    label_a: str, a: list[ComponentSummary], label_b: str, b: list[ComponentSummary]
) -> None:
    names_a = {s.subject_name or s.name for s in a}
    names_b = {s.subject_name or s.name for s in b}
    only_a = names_a - names_b
    only_b = names_b - names_a
    print(f"\n=== {label_a} ({len(a)} components) vs {label_b} ({len(b)} components) ===")
    if only_a:
        print(f"  Found only by {label_a}: {sorted(only_a)}")
    if only_b:
        print(f"  Found only by {label_b}: {sorted(only_b)}")
    if not only_a and not only_b:
        print("  No component-name differences.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture_dir", type=Path)
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)

    if not args.fixture_dir.is_dir():
        print(f"not a directory: {args.fixture_dir}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        out_dir = args.out_dir or Path(tmp)
        out_dir.mkdir(parents=True, exist_ok=True)

        this_project = run_this_project(args.fixture_dir)
        cdxgen = _run_cdxgen(args.fixture_dir, out_dir)
        cbomkit = _run_cbomkit_theia(args.fixture_dir, out_dir)

        print(f"cbom_binary_scanner (this project): {len(this_project)} components")
        for summary in this_project:
            print(f"  - {summary}")

        if cdxgen is not None:
            _print_diff("cbom_binary_scanner", this_project, "cdxgen", cdxgen)
        else:
            print("\ncdxgen: not run (see warnings above)")

        if cbomkit is not None:
            _print_diff("cbom_binary_scanner", this_project, "cbomkit-theia", cbomkit)
        else:
            print("\ncbomkit-theia: not run (see warnings above)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
