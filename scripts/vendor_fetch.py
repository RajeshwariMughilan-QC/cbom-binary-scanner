"""Fetches upstream knowledge-base snapshots into `vendor/<source>/<date>/`.

Run by hand, never by the package and never by the test suite — see
`docs/plans/x1-knowledge-base-expansion.md` §"Invariants". The scanner reads
vendored bytes only; nothing in `src/` may reach the network, at import time
or at any other time.

Each snapshot directory gets a `MANIFEST.toml` recording, per file, the exact
URL it came from, the fetch date, its SHA-256, and the upstream licence. Two
things depend on that manifest: `tests/test_vendor_snapshots.py`, which
verifies the bytes still hash to what the manifest claims (offline), and the
`snapshot-drift` CI job, which re-fetches and reports when upstream has moved.

Usage:
    python scripts/vendor_fetch.py                 # fetch every source
    python scripts/vendor_fetch.py std-curves      # one source
    python scripts/vendor_fetch.py --check         # re-fetch, diff, do not write
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

VENDOR_ROOT = Path(__file__).resolve().parent.parent / "vendor"
USER_AGENT = "cbom-binary-scanner vendor_fetch (knowledge-base snapshot)"
TIMEOUT_SECONDS = 60

# std-curves stores one `curves.json` per standardisation body. Listed
# explicitly rather than discovered through the GitHub API so a fetch is
# reproducible from this file alone, and so a new upstream category is a
# visible diff here rather than a silent change in what we vendor.
_STD_CURVE_CATEGORIES = (
    "anssi",
    "bls",
    "bn",
    "brainpool",
    "gost",
    "mnt",
    "nist",
    "nums",
    "oakley",
    "oscaa",
    "other",
    "secg",
    "wtls",
    "x962",
    "x963",
)


@dataclass(frozen=True)
class Source:
    """One upstream knowledge-base source.

    `license_note` is recorded per source because the licence governs what we
    may do with the *content*, not just the file: the plan's exclusion list
    (GPLv2 rule sets) is enforced by nobody adding them here, so every entry
    states its licence where a reviewer will see it.
    """

    name: str
    license_note: str
    why: str
    files: tuple[tuple[str, str], ...] = field(default_factory=tuple)  # (relative path, URL)


SOURCES: tuple[Source, ...] = (
    Source(
        name="cyclonedx-cryptography-defs",
        license_note="Apache-2.0 (CycloneDX/specification)",
        why=(
            "Tier 1 identity: ~180 algorithm families with standardisation references, "
            "variant naming patterns and primitive types; ~400 curves with OID, form and "
            "cross-standard aliases. Supersedes the names-only enums vendored into "
            "cbom/cyclonedx_registry_data.py."
        ),
        files=(
            (
                "cryptography-defs.json",
                "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/cryptography-defs.json",
            ),
            (
                "cryptography-defs.schema.json",
                "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/cryptography-defs.schema.json",
            ),
        ),
    ),
    Source(
        name="std-curves",
        license_note="MIT (J08nY/std-curves)",
        why=(
            "Tier 2 parameters: per-curve field prime, a/b coefficients, generator, order "
            "and cofactor — exactly what native/bignum_scanner.py (N3b) matches on. "
            "CycloneDX's own curve registry derives from this database, so Tier 1 and "
            "Tier 2 agree by construction."
        ),
        files=(
            (
                "schema.json",
                "https://raw.githubusercontent.com/J08nY/std-curves/master/schema.json",
            ),
            *(
                (
                    f"{category}/curves.json",
                    f"https://raw.githubusercontent.com/J08nY/std-curves/data/{category}/curves.json",
                )
                for category in _STD_CURVE_CATEGORIES
            ),
        ),
    ),
    Source(
        name="openssl-des-spr",
        license_note="Apache-2.0 (OpenSSL 3.x)",
        why=(
            "Tier 3 constants for DES, which cannot be derived: implementations do not "
            "embed FIPS 46-3's published S-boxes (measured: 0 of 84 corpus artifacts). "
            "They embed a preprocessed table folding the S-box lookup together with the "
            "P permutation, and OpenSSL publishes exactly that table. Verified present, "
            "verbatim and little-endian, in both OpenSSL and BoringSSL corpus builds."
        ),
        files=(
            (
                "spr.h",
                "https://raw.githubusercontent.com/openssl/openssl/master/crypto/des/spr.h",
            ),
        ),
    ),
    Source(
        name="iana-tls-parameters",
        license_note=(
            "IANA registry data, public domain per RFC 8126 / IANA terms "
            "(https://www.iana.org/help/licensing-terms)"
        ),
        why=(
            "Tier 1 identity for the protocol layer: cipher-suite and supported-group "
            "code points with their registered names. M4 reports configured TLS and M6 "
            "reports negotiated TLS (`DynamicParameters.cipher_suite`/`tls_version`), and "
            "neither currently has an authority to normalise a suite name against."
        ),
        files=(
            (
                "tls-parameters-4.csv",
                "https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv",
            ),
            (
                "tls-parameters-8.csv",
                "https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv",
            ),
        ),
    ),
    Source(
        name="openssl-objects",
        license_note="Apache-2.0 (OpenSSL 3.x)",
        why=(
            "Tier 1 identity: the canonical OID <-> short/long name table, and the naming "
            "vocabulary a large share of scanned binaries were compiled against."
        ),
        files=(
            (
                "objects.txt",
                "https://raw.githubusercontent.com/openssl/openssl/master/crypto/objects/objects.txt",
            ),
        ),
    ),
)


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        payload: bytes = response.read()
    return payload


def snapshot_dir(source: Source, date: str) -> Path:
    return VENDOR_ROOT / source.name / date


def latest_snapshot(source: Source) -> Path | None:
    root = VENDOR_ROOT / source.name
    if not root.is_dir():
        return None
    dated = sorted(p for p in root.iterdir() if p.is_dir())
    return dated[-1] if dated else None


def write_manifest(target: Path, source: Source, date: str, digests: dict[str, str]) -> None:
    lines = [
        "# Generated by scripts/vendor_fetch.py — do not edit by hand.",
        "#",
        f"# {source.why}",
        "",
        f'source = "{source.name}"',
        f'fetched = "{date}"',
        f'license = "{source.license_note}"',
        "",
    ]
    for relative, url in source.files:
        lines.extend(
            [
                "[[file]]",
                f'path = "{relative}"',
                f'url = "{url}"',
                f'sha256 = "{digests[relative]}"',
                "",
            ]
        )
    (target / "MANIFEST.toml").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def fetch_source(source: Source, date: str, *, check_only: bool) -> int:
    """Returns the number of files whose bytes differ from the newest existing
    snapshot — 0 meaning upstream has not moved. `--check` reports that count
    without writing, which is what the drift job runs."""
    previous = latest_snapshot(source)
    target = snapshot_dir(source, date)
    digests: dict[str, str] = {}
    changed = 0

    for relative, url in source.files:
        payload = fetch(url)
        digest = sha256_of(payload)
        digests[relative] = digest

        prior_path = None if previous is None else previous / relative
        prior_digest = (
            sha256_of(prior_path.read_bytes())
            if prior_path is not None and prior_path.is_file()
            else None
        )
        status = (
            "new" if prior_digest is None else ("changed" if prior_digest != digest else "same")
        )
        if status != "same":
            changed += 1
        print(f"  {status:<8} {source.name}/{relative}  ({len(payload)} bytes, {digest[:12]})")

        if not check_only:
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)

    if not check_only:
        write_manifest(target, source, date, digests)
    return changed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="*", help="source names; default is all")
    parser.add_argument(
        "--check",
        action="store_true",
        help="re-fetch and report differences without writing a new snapshot",
    )
    parser.add_argument(
        "--date",
        default=datetime.now(UTC).strftime("%Y-%m-%d"),
        help="snapshot date directory (default: today, UTC)",
    )
    args = parser.parse_args(argv)

    selected = [s for s in SOURCES if not args.sources or s.name in args.sources]
    if not selected:
        print(f"no such source; known: {', '.join(s.name for s in SOURCES)}", file=sys.stderr)
        return 2

    total_changed = 0
    for source in selected:
        print(f"{source.name} ({source.license_note})")
        total_changed += fetch_source(source, args.date, check_only=args.check)

    if args.check:
        print(f"\n{total_changed} file(s) differ from the newest vendored snapshot")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
