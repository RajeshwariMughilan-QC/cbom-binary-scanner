#!/usr/bin/env python3
"""Fetches real Go-compiled binaries covering every `pclntab` format version.

Kept separate from `build_corpus.py` for the same reason
`build_kotlin_fixtures.py` is: the corpus recipe model is a
compiler x optimisation-level matrix over C libraries built from pinned
source, and Go's axis is neither of those. What matters for
`native/go_pclntab.py` is the **toolchain version**, because the `pcHeader`
layout changed at 1.2, 1.16, 1.18 and 1.20 — an axis `LibraryRecipe` has no
way to express.

**Why the toolchain itself rather than a program we compile.** Building a
crypto-using Go program for seven toolchain versions needs seven Go
toolchains and a container each. But the Go distribution's own `go` and
`gofmt` binaries *are* Go binaries, each compiled by the very version that
ships it — so downloading the release tarball yields ground truth for that
version's `pclntab` format directly, with no build step, no Docker, and no Go
toolchain on the host. `go` additionally links a large part of the standard
crypto library (module checksum verification, GOSUMDB, TLS to the proxy), so
it doubles as a package-attribution fixture: 18 crypto packages recovered
from the 1.16 build, `crypto/dsa` among them.

**Verification.** Every tarball is checked against the SHA-256 published by
`https://go.dev/dl/?mode=json`, recorded below at the time of writing and
re-confirmed against the real downloads. A mismatch aborts rather than
warning — an unverified toolchain binary is not ground truth.

Output lands in `corpus/build/go/` (gitignored, like the rest of
`corpus/build`). Tests that consume it skip when it is absent, so a clean
checkout still passes; run this to make them run for real.

    python3 corpus/scripts/fetch_go_fixtures.py [out_dir]

~816 MB of downloads, ~40 MB retained.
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
        pclntab_format="",
        note=(
            "The go1.2 format (magic 0xFFFFFFFB), whose header is a different "
            "shape entirely. Deliberately NOT supported by the parser — this "
            "fixture exists so that the honest-gap behaviour is tested: "
            "is_go_binary() must still say True so the caller reports a "
            "coverage flag rather than silently finding nothing."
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
