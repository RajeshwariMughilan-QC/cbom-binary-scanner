"""Read .NET single-file bundles (dossier 0017).

`PublishSingleFile=true` appends assemblies, native libraries and config to
the apphost, plus a manifest. Without this reader the app's own assemblies
would go unscanned.

Format per dotnet/runtime v8.0.8 (MIT, vendored in `vendor/dotnet-runtime-bundle`):
- Apphost placeholder (40 bytes): manifest offset (int64, 0 if not a bundle),
  then a 32-byte signature (SHA-256 of ".net core bundle").
- Manifest: major/minor version (uint32 each; 1 = .NET Core 3.x, 2 = .NET 5,
  6 = .NET 6+), file count (int32), bundle ID (7-bit-length string);
  from v2, deps.json and runtimeconfig.json locations (two int64 pairs) and flags (uint64).
- Per file: offset, size (int64); from v6 compressed size (int64, 0 = stored,
  else raw DEFLATE); type (1 byte); path (7-bit-length UTF-8).
  The type comes after the sizes, as in `FileEntry.Write` and the host's reader.

Fields are validated as the host does, and every file must lie between the
apphost and the manifest. This rejects files that only contain the signature
(e.g. `Microsoft.NET.HostModel.dll`).
"""

from __future__ import annotations

import mmap
import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum

Image = bytes | mmap.mmap

# bundle_marker.cpp's placeholder[8:] (HostWriter.cs writes the same bytes):
# SHA-256 of ".net core bundle".
BUNDLE_SIGNATURE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
_SUPPORTED_VERSIONS = frozenset({(1, 0), (2, 0), (6, 0)})
_MAX_FILES = 65_536
# Bundler.GetBinaryWriterStringLength: longer strings fail at bundle time.
_MAX_STRING_BYTES = 16_383


class BundleFileType(IntEnum):
    """`FileType.cs`."""

    UNKNOWN = 0
    ASSEMBLY = 1
    NATIVE_BINARY = 2
    DEPS_JSON = 3
    RUNTIME_CONFIG_JSON = 4
    SYMBOLS = 5


@dataclass(frozen=True)
class BundleEntry:
    path: str
    """Relative to the bundle's source directory, `/`-separated."""

    type: BundleFileType
    offset: int
    size: int
    """Size of the file itself."""

    compressed_size: int
    """Bytes stored in the bundle when DEFLATE-compressed; 0 when stored."""

    @property
    def stored_size(self) -> int:
        return self.compressed_size or self.size


@dataclass(frozen=True)
class BundleManifest:
    major_version: int
    minor_version: int
    bundle_id: str
    entries: tuple[BundleEntry, ...]
    manifest_offset: int

    @property
    def apphost_size(self) -> int:
        """Bytes before the first bundled file: the apphost program itself."""
        return min((e.offset for e in self.entries), default=self.manifest_offset)


class _Reader:
    def __init__(self, data: Image, offset: int) -> None:
        self._data = data
        self.offset = offset

    def unpack(self, fmt: str) -> tuple[int, ...]:
        values = struct.unpack_from(fmt, self._data, self.offset)
        self.offset += struct.calcsize(fmt)
        return values

    def string(self) -> str:
        """BinaryWriter.Write(string): a 7-bit-encoded byte count, then UTF-8."""
        length, shift = 0, 0
        while True:
            (byte,) = self.unpack("<B")
            length |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
            shift += 7
            if shift > 14:  # beyond the two bytes a 16,383-byte limit needs
                raise ValueError("string length prefix too long")
        if length > _MAX_STRING_BYTES or self.offset + length > len(self._data):
            raise ValueError("string out of range")
        text = self._data[self.offset : self.offset + length].decode("utf-8")
        self.offset += length
        return text


def read_bundle(data: Image) -> BundleManifest | None:
    """Bundle manifest of the apphost in `data` (bytes or mmap), or `None` if not a bundle.

    Uses the first signature found, as the host does."""
    signature_at = data.find(BUNDLE_SIGNATURE)
    if signature_at < 8:
        return None
    (manifest_offset,) = struct.unpack_from("<q", data, signature_at - 8)
    if not signature_at < manifest_offset < len(data):
        return None  # 0: an apphost that was never bundled
    try:
        return _manifest(data, manifest_offset)
    except (struct.error, ValueError, UnicodeDecodeError):
        return None


def _manifest(data: Image, manifest_offset: int) -> BundleManifest | None:
    reader = _Reader(data, manifest_offset)
    major, minor, count = reader.unpack("<IIi")
    if (major, minor) not in _SUPPORTED_VERSIONS or not 0 < count <= _MAX_FILES:
        return None
    bundle_id = reader.string()
    if major >= 2:
        reader.unpack("<qqqqQ")  # deps.json and runtimeconfig.json locations, flags
    entries = []
    for _ in range(count):
        if major >= 6:
            offset, size, compressed = reader.unpack("<qqq")
        else:
            (offset, size), compressed = reader.unpack("<qq"), 0
        (raw_type,) = reader.unpack("<B")
        path = reader.string()
        # file_entry_t::is_valid, and the bundle's own layout: every file is
        # appended after the apphost and before the manifest.
        if offset <= 0 or size < 0 or compressed < 0 or raw_type >= len(BundleFileType):
            return None
        entry = BundleEntry(path, BundleFileType(raw_type), offset, size, compressed)
        if offset + entry.stored_size > manifest_offset:
            return None
        entries.append(entry)
    return BundleManifest(major, minor, bundle_id, tuple(entries), manifest_offset)


def entry_bytes(data: Image, entry: BundleEntry) -> bytes | None:
    """The file `entry` describes, decompressed; `None` if its size does not match."""
    stored = data[entry.offset : entry.offset + entry.stored_size]
    if not entry.compressed_size:
        return stored if len(stored) == entry.size else None
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)  # DeflateStream: raw DEFLATE, no header
    try:
        out = inflater.decompress(stored, entry.size + 1)
    except zlib.error:
        return None
    return out if len(out) == entry.size and not inflater.unconsumed_tail else None
