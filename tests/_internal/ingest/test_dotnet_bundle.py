""".NET single-file bundle tests (dossier 0017).

Fixtures: `dotnet publish -p:PublishSingleFile=true --self-contained false`
with SDK 8.0.400 from `tests/fixtures/managed/dotnet_bundle/src` (net8.0,
win-x64 and linux-x64) and `src_legacy` (net5.0, netcoreapp3.1), one per
manifest version (6.0, 2.0, 1.0). The program uses SHA-256, AES-256-CBC and
RSA-3072/PSS/SHA-384.

DEFLATE is only used by self-contained bundles (too large to commit), so it
is tested on a bundle built here to the documented layout (also checked on
a real self-contained build: 169 of 171 files compressed and inflated correctly).
"""

from __future__ import annotations

import json
import logging
import struct
import tempfile
import zipfile
import zlib
from pathlib import Path

import pytest

from cbom_binary_scanner import scan
from cbom_binary_scanner._internal.evidence import CoverageFlag, hypothesis_name
from cbom_binary_scanner._internal.ingest.dotnet_bundle import (
    BUNDLE_SIGNATURE,
    BundleFileType,
    entry_bytes,
    read_bundle,
)
from cbom_binary_scanner._internal.ingest.extract import ExtractedFile, extract_recursive

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_bundle"
_APP = ("CryptoBundle.dll", "CryptoBundle.runtimeconfig.json", "CryptoBundle.deps.json")


@pytest.mark.parametrize(
    ("fixture", "version", "typed"),
    [
        ("net8_win_x64.exe", (6, 0), True),
        ("net8_linux_x64", (6, 0), True),
        ("net5_win_x64.exe", (2, 0), True),
        # The netcoreapp3.x bundler did not classify files: every type is 0.
        ("netcoreapp31_win_x64.exe", (1, 0), False),
    ],
)
def test_a_real_bundle_lists_its_files(fixture: str, version: tuple[int, int], typed: bool) -> None:
    data = (FIXTURES / fixture).read_bytes()
    manifest = read_bundle(data)

    assert manifest is not None
    assert (manifest.major_version, manifest.minor_version) == version
    assert sorted(e.path for e in manifest.entries) == sorted(_APP)
    by_path = {e.path: e for e in manifest.entries}
    assembly = entry_bytes(data, by_path["CryptoBundle.dll"])
    assert assembly is not None and assembly[:2] == b"MZ"
    config = entry_bytes(data, by_path["CryptoBundle.runtimeconfig.json"])
    assert config is not None and "runtimeOptions" in json.loads(config)
    if typed:
        assert by_path["CryptoBundle.dll"].type is BundleFileType.ASSEMBLY
        assert by_path["CryptoBundle.deps.json"].type is BundleFileType.DEPS_JSON
    # The apphost ends where the first bundled file begins.
    assert manifest.apphost_size == min(e.offset for e in manifest.entries)


def _string(text: str) -> bytes:
    raw = text.encode()
    assert len(raw) < 128  # one-byte 7-bit length prefix
    return bytes([len(raw)]) + raw


def _bundle(
    files: list[tuple[str, BundleFileType, bytes, bool]],
    *,
    major: int = 6,
    manifest_offset: int | None = None,
) -> bytes:
    """An apphost stub carrying the placeholder, the files, then the manifest."""
    placeholder_at = 0x40
    body = bytearray(b"MZ" + bytes(placeholder_at - 2) + bytes(8) + BUNDLE_SIGNATURE + bytes(24))
    records = []
    for path, file_type, content, compress in files:
        if compress:
            deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            stored = deflate.compress(content) + deflate.flush()
        else:
            stored = content
        records.append((len(body), len(content), len(stored) if compress else 0, file_type, path))
        body += stored
    offset = len(body)
    manifest = struct.pack("<IIi", major, 0, len(files)) + _string("AbCdEfGhIjKl")
    if major >= 2:
        manifest += struct.pack("<qqqqQ", 0, 0, 0, 0, 0)
    for start, size, compressed, file_type, path in records:
        manifest += struct.pack("<qq", start, size)
        if major >= 6:
            manifest += struct.pack("<q", compressed)
        manifest += bytes([file_type]) + _string(path)
    struct.pack_into(
        "<q", body, placeholder_at, offset if manifest_offset is None else manifest_offset
    )
    return bytes(body + manifest)


_PAYLOAD = b"assembly bytes " * 200


def test_a_compressed_file_is_inflated_to_its_declared_size() -> None:
    data = _bundle(
        [
            ("App.dll", BundleFileType.ASSEMBLY, _PAYLOAD, True),
            ("a.json", BundleFileType.DEPS_JSON, b"{}", False),
        ]
    )
    manifest = read_bundle(data)

    assert manifest is not None
    compressed, stored = manifest.entries
    assert 0 < compressed.compressed_size < compressed.size
    assert entry_bytes(data, compressed) == _PAYLOAD
    assert entry_bytes(data, stored) == b"{}"


def test_a_compressed_file_that_does_not_inflate_to_its_size_is_not_returned() -> None:
    data = bytearray(_bundle([("App.dll", BundleFileType.ASSEMBLY, _PAYLOAD, True)]))
    manifest = read_bundle(bytes(data))
    assert manifest is not None
    entry = manifest.entries[0]
    data[entry.offset : entry.offset + 8] = b"\xff" * 8  # corrupt the stream

    assert entry_bytes(bytes(data), entry) is None


@pytest.mark.parametrize(
    "data",
    [
        # An apphost that was never bundled: the offset slot is zero. So is the
        # SDK's own Microsoft.NET.HostModel.dll, which holds the placeholder.
        _bundle([("App.dll", BundleFileType.ASSEMBLY, b"x", False)], manifest_offset=0),
        _bundle([("App.dll", BundleFileType.ASSEMBLY, b"x", False)], manifest_offset=1 << 40),
        _bundle([("App.dll", BundleFileType.ASSEMBLY, b"x", False)], major=3),
        _bundle([]),
        b"MZ" + bytes(200),
    ],
    ids=["never-bundled", "offset-past-end", "unknown-version", "no-files", "no-signature"],
)
def test_bytes_that_are_not_a_bundle_are_not_read_as_one(data: bytes) -> None:
    assert read_bundle(data) is None


def test_a_file_reaching_into_the_manifest_is_rejected() -> None:
    data = bytearray(_bundle([("App.dll", BundleFileType.ASSEMBLY, b"abcd", False)]))
    manifest = read_bundle(bytes(data))
    assert manifest is not None
    # Rewrite the entry's size so its bytes would overlap the manifest.
    size_at = data.find(struct.pack("<qq", manifest.entries[0].offset, 4)) + 8
    struct.pack_into("<q", data, size_at, 4096)

    assert read_bundle(bytes(data)) is None


def test_a_truncated_manifest_is_not_a_bundle() -> None:
    data = _bundle([("App.dll", BundleFileType.ASSEMBLY, b"abcd", False)])

    assert read_bundle(data[:-3]) is None


# ------------------------------------------------------------------ extraction


def _chains(result_files: tuple[ExtractedFile, ...]) -> dict[tuple[str, ...], int]:
    return {f.containment.as_tuple(): f.size_bytes for f in result_files}


def test_extraction_lists_the_apphost_and_each_bundled_file(tmp_path: Path) -> None:
    path = FIXTURES / "net8_win_x64.exe"
    manifest = read_bundle(path.read_bytes())
    assert manifest is not None

    result = extract_recursive(path, "app.exe", tmp_path)

    # The program, without its payload, then each bundled file.
    expected: dict[tuple[str, ...], int] = {("app.exe",): manifest.apphost_size}
    expected.update({("app.exe", e.path): e.size for e in manifest.entries})
    assert _chains(result.files) == expected
    flags = [c for c in result.coverage if c.flag is CoverageFlag.DOTNET_SINGLE_FILE_BUNDLE]
    assert flags and flags[0].detail == "bundle 6.0, 3 files (0 compressed)"


def test_a_bundle_inside_an_archive_is_not_also_analysed_whole(tmp_path: Path) -> None:
    """A bundle inside an archive is not also analysed as a whole file."""
    archive = tmp_path / "release.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(FIXTURES / "net8_linux_x64", "bin/app")
    out = tmp_path / "out"
    out.mkdir()

    chains = _chains(extract_recursive(archive, "release.zip", out).files)

    manifest = read_bundle((FIXTURES / "net8_linux_x64").read_bytes())
    assert manifest is not None
    assert chains[("release.zip", "bin/app")] == manifest.apphost_size
    assert ("release.zip", "bin/app", "CryptoBundle.dll") in chains
    assert len(chains) == 1 + len(manifest.entries)


def test_a_plain_executable_is_still_analysed_as_itself(tmp_path: Path) -> None:
    path = FIXTURES.parent / "dotnet_dll" / "CryptoUsage.dll"

    result = extract_recursive(path, "CryptoUsage.dll", tmp_path)

    assert _chains(result.files) == {("CryptoUsage.dll",): path.stat().st_size}


def test_the_application_crypto_inside_a_bundle_is_found() -> None:
    """The application's crypto inside a bundle is found."""
    result = scan(
        FIXTURES / "net8_win_x64.exe",
        logger=logging.getLogger(__name__),
        temp_dir_factory=tempfile.TemporaryDirectory,
    )

    found = {
        hypothesis_name(e.hypothesis)
        for e in result.evidence
        if e.containment_chain[-1:] == ("CryptoBundle.dll",)
    }
    assert {"AES", "RSA", "SHA256"} <= found
