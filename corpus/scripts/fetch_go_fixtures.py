#!/usr/bin/env python3
"""Fetch real Go binaries covering every `pclntab` format version.

The `pcHeader` layout changed at Go 1.2, 1.16, 1.18 and 1.20, and from 1.26
`textStart` is empty, so the axis that matters is the toolchain version.

Uses each release's own `go` and `gofmt` binaries (built by that release),
so no Go toolchain or Docker is needed. `go` also links much of the crypto
library (e.g. 18 crypto packages in 1.16, including `crypto/dsa`).

Each tarball is checked against the SHA-256 from go.dev/dl; a mismatch aborts.

Output goes to gitignored `corpus/build/go/`; tests using it skip when absent.

    python3 corpus/scripts/fetch_go_fixtures.py [out_dir]

About 1.1 GB downloaded, 186 MB kept (2026-10-23, 11 releases).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

_BASE_URL = "https://go.dev/dl"


@dataclass(frozen=True)
class GoRelease:
    version: str
    sha256: str
    pclntab_format: str  # what `find_pclntab` must report, or "" if unsupported
    note: str


# One release per format branch, plus a second of each where the branch spans
# two Go versions — a format that only ever gets tested on one binary is a
# format that has only been tested once (dossier 0002: a wrong parser passed on
# `kubectl.exe` and failed on `docker.exe`).
RELEASES: tuple[GoRelease, ...] = (
    GoRelease(
        version="go1.15.15",
        sha256="0885cf046a9f099e260d98d9ec5d19ea9328f34c8dc4956e1d3cd87daaddb345",
        pclntab_format="go1.2-1.15",
        note=(
            "The go1.2 format (magic 0xFFFFFFFB), whose header is a different "
            "shape entirely: no name-table offset, functab straight after the "
            "header, and _func offsets relative to the table start. Read since "
            "W1 P4 (2026-10-01); before that this fixture tested the "
            "honest-gap behaviour instead."
        ),
    ),
    GoRelease(
        version="go1.16",
        sha256="013a489ebb3e24ef3d915abe5b94c3286c070dfe0818d5bca8108f1d6e8440d2",
        pclntab_format="go1.16-1.17",
        note="First release of the 0xFFFFFFFA format: no reserved textStart slot.",
    ),
    GoRelease(
        version="go1.17.13",
        sha256="4cdd2bc664724dc7db94ad51b503512c5ae7220951cac568120f64f8e94399fc",
        pclntab_format="go1.16-1.17",
        note="Second binary for the no-reserved-slot branch.",
    ),
    GoRelease(
        version="go1.18.10",
        sha256="5e05400e4c79ef5394424c0eff5b9141cb782da25f64f79d54c98af0a37f8d49",
        pclntab_format="go1.18-1.19",
        note="0xFFFFFFF0 — the reserved slot appears here. Off-by-one-word territory.",
    ),
    GoRelease(
        version="go1.19.13",
        sha256="4643d4c29c55f53fa0349367d7f1bb5ca554ea6ef528c146825b0f8464e2e668",
        pclntab_format="go1.18-1.19",
        note="Second binary for the reserved-slot branch.",
    ),
    GoRelease(
        version="go1.21.13",
        sha256="502fc16d5910562461e6a6631fb6377de2322aad7304bf2bcd23500ba9dab4a7",
        pclntab_format="go1.20+",
        note="0xFFFFFFF1, the current format.",
    ),
    GoRelease(
        version="go1.23.4",
        sha256="6924efde5de86fe277676e929dc9917d466efa02fb934197bc2eba35d5680971",
        pclntab_format="go1.20+",
        note="A later 0xFFFFFFF1 build, to catch drift within the branch.",
    ),
    # Every release since, so a format change lands as a failing fixture the
    # release it happens rather than whenever someone next adds one. Checksums
    # from https://go.dev/dl/?mode=json&include=all, read 2026-10-23.
    GoRelease(
        version="go1.24.13",
        sha256="1fc94b57134d51669c72173ad5d49fd62afb0f1db9bf3f798fd98ee423f8d730",
        pclntab_format="go1.20+",
        note=(
            "First release with crypto/internal/fips140: the standard library's "
            "algorithms moved packages, which the name mapping has to follow."
        ),
    ),
    GoRelease(
        version="go1.25.14",
        sha256="a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712",
        pclntab_format="go1.20+",
        note="0xFFFFFFF1 still; a drift check within the branch.",
    ),
    GoRelease(
        version="go1.26.10",
        sha256="ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5",
        pclntab_format="go1.20+",
        note="The toolchain crypto-bench builds its newest Go programs with.",
    ),
    GoRelease(
        version="go1.27.3",
        sha256="65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40",
        pclntab_format="go1.20+",
        note="The current stable release at the time of writing.",
    ),
)

# `go` links most of the standard crypto library; `gofmt` links none of it.
# Keeping both is deliberate: `gofmt` is the negative control that proves a
# clean parse with zero crypto packages is reported as zero, not as noise.
_WANTED = ("go", "gofmt")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fetch(release: GoRelease, out_dir: Path, scratch: Path) -> list[dict[str, object]]:
    url = f"{_BASE_URL}/{release.version}.linux-amd64.tar.gz"
    tarball = scratch / f"{release.version}.tar.gz"

    print(f"  fetching {url}")
    with urllib.request.urlopen(url) as response, tarball.open("wb") as handle:  # noqa: S310
        shutil.copyfileobj(response, handle)

    actual = _sha256(tarball)
    if actual != release.sha256:
        raise SystemExit(
            f"checksum mismatch for {release.version}:\n"
            f"  expected {release.sha256}\n"
            f"  got      {actual}\n"
            "Refusing to use an unverified toolchain binary as ground truth."
        )

    collected: list[dict[str, object]] = []
    with tarfile.open(tarball) as archive:
        for name in _WANTED:
            member = archive.getmember(f"go/bin/{name}")
            extracted = archive.extractfile(member)
            if extracted is None:
                raise SystemExit(f"go/bin/{name} is not a regular file in {release.version}")
            destination = out_dir / f"{name}-{release.version}"
            destination.write_bytes(extracted.read())
            collected.append(
                {
                    "path": destination.name,
                    "binary": name,
                    "go_version": release.version,
                    "expected_pclntab_format": release.pclntab_format,
                    "size": destination.stat().st_size,
                    "sha256": _sha256(destination),
                }
            )
            print(f"    -> {destination.name} ({destination.stat().st_size:,} bytes)")

    tarball.unlink()
    return collected


def main() -> int:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("corpus/build/go")
    out_dir.mkdir(parents=True, exist_ok=True)

    entries: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        for release in RELEASES:
            print(f"{release.version}: {release.note}")
            entries.extend(_fetch(release, out_dir, scratch))

    manifest = out_dir / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "source": _BASE_URL,
                "rationale": (
                    "Each Go distribution's own binaries are compiled by that "
                    "release, so they are ground truth for that version's "
                    "pclntab format without needing a Go toolchain or Docker."
                ),
                "binaries": entries,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"\n{len(entries)} binaries -> {out_dir}")
    print(f"manifest: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
