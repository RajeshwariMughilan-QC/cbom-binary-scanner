#!/usr/bin/env python3
"""Downloads the four pinned `.deb` packages in `corpus/deb_fixtures.py`
(Botan, LibTomCrypt, GnuTLS, NSS — real, official, pre-built Linux packages,
not compiled by this project), verifies each against its pinned SHA-256, and
extracts the one real shared-library member each package carries into
`corpus/build/<name>/system-package/<file>.so`, recording what was extracted
in `corpus/build/deb_fixtures_manifest.json`.

This is a small, self-contained `.deb`/`ar`/`tar` reader rather than a call
into this project's own `_internal/ingest/extract.py` — that module is built
around the full recursive-extraction pipeline (temp directories, dedup,
containment chains, byte-budget limits for *untrusted* input); this script
handles exactly four pinned, hash-verified, developer-controlled files, the
same "outside the scanner package's own no-shell=True rule" carve-out
`build_corpus.py`'s own docstring already claims for build tooling.

Usage:
    python corpus/scripts/fetch_deb_fixtures.py [--out corpus/build]

Requires network access (downloads from deb.debian.org / archive.ubuntu.com)
and either the `zstandard` Python package or a `zstd` binary on PATH (only
LibTomCrypt's package uses zstd-compressed data; the other three use xz,
handled by the standard library's `lzma` module).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deb_fixtures import DEB_FIXTURES, DebFixture


@dataclass(frozen=True)
class FetchedFixture:
    name: str
    url: str
    deb_sha256: str
    so_path: str
    so_sha256: str
    so_size_bytes: int
    extracted_version: str


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_ar(data: bytes) -> dict[str, bytes]:
    """Minimal `ar` (common/BSD variant, as Debian's `dpkg-deb` writes)
    reader: global magic, then a sequence of 60-byte member headers each
    followed by that many content bytes, 2-byte-aligned."""
    if data[:8] != b"!<arch>\n":
        msg = "not an ar archive (missing '!<arch>\\n' magic)"
        raise ValueError(msg)
    members: dict[str, bytes] = {}
    pos = 8
    while pos < len(data):
        header = data[pos : pos + 60]
        if len(header) < 60:
            break
        name = header[0:16].decode("ascii").strip()
        size = int(header[48:58].decode("ascii").strip())
        pos += 60
        members[name] = data[pos : pos + size]
        pos += size
        if pos % 2 == 1:  # ar entries are 2-byte aligned
            pos += 1
    return members


def _decompress_zstd(data: bytes) -> bytes:
    try:
        import zstandard

        return zstandard.ZstdDecompressor().decompress(data, max_output_size=200 * 1024 * 1024)
    except ImportError:
        zstd_path = shutil.which("zstd")
        if zstd_path is None:
            msg = (
                "LibTomCrypt's .deb uses zstd-compressed data.tar.zst and neither the "
                "'zstandard' Python package nor a 'zstd' binary is available — install "
                "one of them to fetch this fixture."
            )
            raise RuntimeError(msg) from None
        result = subprocess.run(  # noqa: S603 -- full resolved path, no shell, hash-verified input
            [zstd_path, "-d", "-c"], input=data, capture_output=True, check=True
        )
        return result.stdout


def _decompress_data_tar(members: dict[str, bytes]) -> bytes:
    if "data.tar.xz" in members:
        import lzma

        return lzma.decompress(members["data.tar.xz"])
    if "data.tar.zst" in members:
        return _decompress_zstd(members["data.tar.zst"])
    msg = f"no recognized data.tar member found among {list(members)}"
    raise ValueError(msg)


def _control_symbols(members: dict[str, bytes]) -> bytes | None:
    """The `symbols` file from a .deb's control.tar, when the package has one."""
    for name, raw in members.items():
        if not name.startswith("control.tar"):
            continue
        if name.endswith(".xz"):
            import lzma

            raw = lzma.decompress(raw)
        elif name.endswith(".zst"):
            raw = _decompress_zstd(raw)
        elif name.endswith(".gz"):
            raw = gzip.decompress(raw)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
            for member in tf.getmembers():
                if member.name.lstrip("./") == "symbols" and member.isfile():
                    extracted = tf.extractfile(member)
                    return extracted.read() if extracted is not None else None
    return None


def _from_snapshot(url: str) -> bytes:
    """A pinned Debian package that has left the live pool (superseded by a newer
    upload) is still on snapshot.debian.org. Look its file hash up by binary
    package name and filename; the caller's SHA-256 pin still decides."""
    filename = url.rsplit("/", 1)[1]
    binary = filename.split("_", 1)[0]
    api = "https://snapshot.debian.org/mr/binary/"
    with urllib.request.urlopen(f"{api}{binary}/", timeout=60) as response:  # noqa: S310
        versions = json.load(response)["result"]
    upstream = filename.split("_")[1]
    for entry in versions:
        if entry["binary_version"].split(":", 1)[-1] != upstream:
            continue
        info_url = (
            f"https://snapshot.debian.org/mr/package/{entry['source']}/{entry['version']}"
            f"/binfiles/{binary}/{entry['binary_version']}?fileinfo=1"
        )
        with urllib.request.urlopen(info_url, timeout=60) as response:
            fileinfo = json.load(response)["fileinfo"]
        for sha1, seen in fileinfo.items():
            if any(item["name"] == filename and item["archive_name"] == "debian" for item in seen):
                print(f"  not in the live pool; fetching {filename} from snapshot.debian.org")
                file_url = f"https://snapshot.debian.org/file/{sha1}"
                with urllib.request.urlopen(file_url, timeout=120) as response:
                    data: bytes = response.read()
                    return data
    msg = f"{filename}: not in the live pool and not found on snapshot.debian.org"
    raise RuntimeError(msg)


def fetch_one(fixture: DebFixture, out_dir: Path) -> FetchedFixture:
    print(f"fetching {fixture.name}: {fixture.url}")
    try:
        with urllib.request.urlopen(fixture.url, timeout=60) as response:  # noqa: S310 -- pinned https URL
            deb_bytes = response.read()
    except urllib.error.HTTPError as exc:
        if exc.code != 404 or "deb.debian.org" not in fixture.url:
            raise
        deb_bytes = _from_snapshot(fixture.url)

    actual_sha256 = _sha256(deb_bytes)
    if actual_sha256 != fixture.deb_sha256:
        msg = (
            f"{fixture.name}: downloaded .deb SHA-256 mismatch — expected "
            f"{fixture.deb_sha256}, got {actual_sha256}. The upstream file may have "
            "changed; do not proceed without re-verifying provenance."
        )
        raise RuntimeError(msg)

    symbols: bytes | None = None
    if fixture.archive_format == "apk":
        # Alpine: signature, control and data tar streams, gzip-concatenated.
        payload = gzip.decompress(deb_bytes)
        tf_options = {"ignore_zeros": True}
    else:
        ar_members = _parse_ar(deb_bytes)
        payload = _decompress_data_tar(ar_members)
        tf_options = {}
        symbols = _control_symbols(ar_members)
    with tarfile.open(fileobj=io.BytesIO(payload), **tf_options) as tf:  # type: ignore[arg-type]
        member = tf.extractfile(fixture.so_member)
        if member is None:
            msg = f"{fixture.name}: {fixture.so_member!r} not found in the package"
            raise RuntimeError(msg)
        so_bytes = member.read()

    lib_dir = out_dir / fixture.name.lower() / "system-package"
    lib_dir.mkdir(parents=True, exist_ok=True)
    so_path = lib_dir / (Path(fixture.so_member).name)
    so_path.write_bytes(so_bytes)
    if symbols is not None:
        # deb-symbols(5): each exported symbol with the first package version
        # that provided it — W1b P6's version data. Kept beside the library.
        so_path.with_name(so_path.name + ".symbols").write_bytes(symbols)

    return FetchedFixture(
        name=fixture.name,
        url=fixture.url,
        deb_sha256=fixture.deb_sha256,
        so_path=str(so_path.relative_to(out_dir)),
        so_sha256=_sha256(so_bytes),
        so_size_bytes=len(so_bytes),
        extracted_version=fixture.expected_version,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("corpus/build"))
    args = parser.parse_args()

    fetched = []
    for fixture in DEB_FIXTURES:
        fetched.append(fetch_one(fixture, args.out))

    manifest_path = args.out / "deb_fixtures_manifest.json"
    manifest_path.write_text(json.dumps([asdict(f) for f in fetched], indent=2) + "\n")
    print(f"wrote {manifest_path} ({len(fetched)} fixtures)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
