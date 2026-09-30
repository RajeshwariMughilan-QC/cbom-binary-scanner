"""The command-line entry point.

Until now the package was importable and not runnable: no `[project.scripts]`,
no `__main__`, so using it meant writing Python and knowing that `scan` wants
a logger and a temp-directory factory injected. Those injection points exist
so the library never configures logging or picks a scratch location on a
caller's behalf — correct for a library, and exactly the friction a person
scanning a binary should not have to care about. This supplies the defaults
and keeps them out of the library.

    cbom-scan firmware.bin
    cbom-scan app.jar --format 1.6 -o app.cdx.json
    cbom-scan lib.so --format internal --quiet

Output goes to stdout by default so it composes with `jq` and friends;
progress and warnings go to stderr, so redirecting stdout yields a clean
document. Exit status is 0 when the scan completed, 2 when the artifact could
not be read at all — not "found no cryptography", which is a legitimate
result and exits 0.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any

from cbom_binary_scanner._internal.cbom.emit import emit_cbom
from cbom_binary_scanner._internal.composition.capabilities import get_host_capabilities_manifest
from cbom_binary_scanner._internal.evidence import hypothesis_name
from cbom_binary_scanner._internal.ingest.extract import ExtractLimits
from cbom_binary_scanner._internal.pipeline import scan_artifact

_FORMATS = ("1.7", "1.6", "internal", "summary")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cbom-scan",
        description=(
            "Scan a binary, archive, container image or application package and "
            "report the cryptography it contains as a CycloneDX CBOM."
        ),
        epilog=(
            "Exit status: 0 if the scan ran (including when it found nothing), "
            "2 if the artifact could not be read."
        ),
    )
    parser.add_argument("artifact", type=Path, nargs="?", default=None, help="file to scan")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="print host system capability manifest (available optional engines) and exit",
    )
    parser.add_argument(
        "--format",
        choices=_FORMATS,
        default="1.7",
        help=(
            "1.7 (default) or 1.6 for CycloneDX; 'internal' for the "
            "version-independent document, which carries evidence the CycloneDX "
            "shapes have no field for; 'summary' for a short human-readable report"
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="write here instead of stdout",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        help="how far to recurse into nested archives (default: the library's own)",
    )
    parser.add_argument(
        "--serial-number",
        help="fixed BOM serial (a bare UUID) for reproducible output",
    )
    parser.add_argument(
        "--timestamp",
        help="fixed ISO-8601 timestamp for reproducible output",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress progress on stderr; the document on stdout is unaffected",
    )
    return parser


def _summary(result: Any) -> str:
    """A short report for a person, not a machine.

    Assets are grouped by confidence because that is the first question a
    reader has about a finding, and the coverage flags are printed in full:
    they are the scanner saying what it could *not* see, and omitting them
    from a human-facing summary would be the one dishonest thing this output
    could do.
    """
    lines = [f"{result.artifact_path}", f"  files scanned: {result.files_scanned}"]
    if result.files_skipped:
        lines.append(f"  files skipped: {len(result.files_skipped)}")

    by_confidence: dict[str, list[str]] = {}
    for asset in result.assets:
        entry = asset.to_dict()
        # `hypothesis_name` rather than the bare name: three TLS findings
        # about one artifact (a weak version enabled, a weak suite restored,
        # post-quantum key exchange disabled) are three assets, and printing
        # all of them as "tls" would undo the distinction the correlator keeps.
        by_confidence.setdefault(entry["confidence"], []).append(hypothesis_name(asset.hypothesis))

    lines.append(f"  crypto assets: {len(result.assets)}")
    for level in ("very_high", "high", "medium", "low", "none"):
        names = sorted(set(by_confidence.get(level, ())))
        if names:
            lines.append(f"    {level:<10} {', '.join(names)}")

    if result.coverage:
        lines.append("  coverage flags (what was not analysed):")
        for record in result.coverage:
            entry = record.to_dict() if hasattr(record, "to_dict") else {}
            detail = entry.get("detail") or ""
            lines.append(f"    {entry.get('flag')}{': ' + detail if detail else ''}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.preflight:
        manifest = get_host_capabilities_manifest()
        print(json.dumps(manifest.to_dict(), indent=2, sort_keys=True))
        return 0

    if args.artifact is None:
        parser.error("the following arguments are required: artifact")

    logging.basicConfig(
        level=logging.ERROR if args.quiet else logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )
    logger = logging.getLogger("cbom-scan")

    if not args.artifact.is_file():
        print(f"cbom-scan: not a readable file: {args.artifact}", file=sys.stderr)
        return 2

    limits = ExtractLimits(max_depth=args.max_depth) if args.max_depth else None
    try:
        result = scan_artifact(
            args.artifact,
            logger=logger,
            temp_dir_factory=tempfile.TemporaryDirectory,
            limits=limits,
        )
    except OSError as error:  # unreadable/truncated input, not a scanner bug
        print(f"cbom-scan: {error}", file=sys.stderr)
        return 2

    if args.format == "summary":
        rendered = _summary(result)
    else:
        output = emit_cbom(result, serial_number=args.serial_number, timestamp=args.timestamp)
        document = {
            "1.7": output.cyclonedx_1_7,
            "1.6": output.cyclonedx_1_6,
            "internal": output.internal,
        }[args.format]
        rendered = json.dumps(document, indent=2, sort_keys=True)

    if args.output is not None:
        args.output.write_text(rendered + "\n", encoding="utf-8")
        logger.info("wrote %s", args.output)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised via the console script
    raise SystemExit(main())
