"""PyInstaller bundles: the CArchive (PKG) and its PYZ (dossier 0024, section 3.2).

Implemented from layout facts only (struct formats and type codes, as dossier 0024 section 3.2
lists them; decision 2): no code from PyInstaller (GPL-2.0+ with bootloader exception) or from
the GPL extractors.

- CArchive, appended to the bootloader (or held in an ELF section / Mach-O segment): a cookie
  `MEI\\014\\013\\012\\013\\016`, then big-endian package length, TOC offset, TOC length,
  Python version (`312`; `27` / `36` style before 3.10) and, from PyInstaller 2.1, a 64-byte
  Python library name (88 bytes in all; 24 without the name). The package ends where the cookie
  ends; the cookie is found by searching back from the end of the file.
- TOC entries: `!IIIIBc` (entry length, data offset in the package, stored length, length,
  zlib flag, type code) then the NUL-padded name. Type codes: `b` binary, `d` dependency,
  `z` / `Z` PYZ, `m` module, `M` package, `s` script, `x` data, `o` option, `l` splash.
- PYZ: `PYZ\\0`, the build Python's 4-byte pyc magic, `!i` TOC offset, a marshalled TOC
  (a list of `(name, (typecode, offset, length))`, or a dict in old releases; typecode 0
  module, 1 package, 2 data, 3 namespace package); each entry zlib-compressed marshalled code
  with no pyc header. PyInstaller 4.x-5.x `--key` builds encrypt the entries: such entries do
  not inflate and are reported, not read.

Every offset is checked against the bytes it points into; zlib output is capped at the
declared size and a hard limit.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.magic import MagicStatus, classify
from cbom_binary_scanner._internal.python.marshal_reader import DEFAULT_LIMITS as MARSHAL_LIMITS
from cbom_binary_scanner._internal.python.marshal_reader import loads
from cbom_binary_scanner._internal.python.pyc import make_header

Version = tuple[int, int]

COOKIE_MAGIC = b"MEI\014\013\012\013\016"
_COOKIE_NEW = struct.Struct("!8sIIII64s")  # 88 bytes
_COOKIE_OLD = struct.Struct("!8sIIII")  # 24 bytes
_TOC_ENTRY = struct.Struct("!IIIIBc")  # 18 bytes, then the name
PYZ_MAGIC = b"PYZ\0"

MODULE_TYPES = {"m": "module", "M": "package", "s": "script"}
PYZ_TYPES = {0: "module", 1: "package", 2: "data", 3: "namespace"}


@dataclass(frozen=True)
class Limits:
    max_entry: int = 512 * 1024 * 1024  # uncompressed bytes of one entry
    max_entries: int = 200_000
    max_cookie_candidates: int = 32


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class TocEntry:
    name: str
    typecode: str
    offset: int  # in the package
    stored_size: int
    size: int
    compressed: bool


@dataclass(frozen=True)
class CArchive:
    start: int  # file offset of the package
    cookie_offset: int
    cookie_size: int  # 88 or 24
    python_version: Version | None
    python_library: str
    entries: tuple[TocEntry, ...]


@dataclass(frozen=True)
class PyzEntry:
    name: str
    kind: str  # module, package, data, namespace
    offset: int
    size: int


@dataclass(frozen=True)
class Pyz:
    name: str  # its CArchive entry
    magic: int
    version: Version
    entries: tuple[PyzEntry, ...]


@dataclass(frozen=True)
class BundleModule:
    name: str  # dotted module name (scripts: the entry name)
    kind: str  # script, module, package
    container: str  # "carchive" or the PYZ's entry name
    pyc: bytes  # header + marshalled code


@dataclass(frozen=True)
class BundleFile:
    name: str
    typecode: str  # b binary, x data
    data: bytes


@dataclass
class Bundle:
    data: bytes
    archive: CArchive
    pyz: list[Pyz]
    problems: list[str] = field(default_factory=list)
    limits: Limits = DEFAULT_LIMITS
    blobs: dict[str, bytes] = field(default_factory=dict)  # each PYZ's bytes, by entry name

    @property
    def encrypted(self) -> bool:
        """A PyInstaller 4.x-5.x `--key` build (its key module is in the archive)."""
        return any(e.name == "pyimod00_crypto_key" for e in self.archive.entries) or any(
            p.endswith("(encrypted PYZ?)") for p in self.problems
        )

    def entry_data(self, entry: TocEntry) -> bytes:
        return read_entry(self.data, self.archive, entry, self.limits)

    def modules(self) -> Iterator[BundleModule]:
        """Every script and module as a pyc (the build's magic prepended where the entry is
        bare marshalled code). Entries that cannot be read are recorded in `problems`."""
        magic = self.pyz[0].magic if self.pyz else None
        version = self.pyz[0].version if self.pyz else self.archive.python_version
        for entry in self.archive.entries:
            if entry.typecode not in MODULE_TYPES:
                continue
            try:
                raw = self.entry_data(entry)
            except PythonFormatError as exc:
                self.problems.append(f"{entry.name}: {exc}")
                continue
            if classify(raw[:4]) is not None:
                pyc = raw  # older builds store whole pycs
            else:
                try:
                    pyc = make_header(version, magic) + raw if version else b""
                except KeyError:
                    pyc = b""
                if not pyc:
                    self.problems.append(f"{entry.name}: Python version {version} unknown")
                    continue
            yield BundleModule(entry.name, MODULE_TYPES[entry.typecode], "carchive", pyc)
        for pyz in self.pyz:
            blob = self.blobs[pyz.name]
            header = make_header(pyz.version, pyz.magic)
            for item in pyz.entries:
                if item.kind not in {"module", "package"}:
                    continue
                try:
                    raw = read_pyz_entry(blob, item, self.limits)
                except PythonFormatError as exc:
                    self.problems.append(f"{pyz.name}:{item.name}: {exc}")
                    continue
                yield BundleModule(item.name, item.kind, pyz.name, header + raw)

    def files(self) -> Iterator[BundleFile]:
        """Embedded binaries (`b`) and data files (`x`), for the native and config scanners."""
        for entry in self.archive.entries:
            if entry.typecode not in {"b", "x"}:
                continue
            try:
                yield BundleFile(entry.name, entry.typecode, self.entry_data(entry))
            except PythonFormatError as exc:
                self.problems.append(f"{entry.name}: {exc}")


def inflate(data: bytes, limit: int, expected: int | None = None) -> bytes:
    """zlib-decompress at most `limit` bytes; the whole stream must be there."""
    engine = zlib.decompressobj()
    try:
        out = engine.decompress(data, limit + 1)
    except zlib.error as exc:
        raise PythonFormatError(f"bad zlib data: {exc}") from exc
    if len(out) > limit or engine.unconsumed_tail:
        raise PythonFormatError(f"zlib data inflates beyond {limit} bytes")
    if not engine.eof:
        raise PythonFormatError("zlib data truncated")
    if expected is not None and len(out) != expected:
        raise PythonFormatError(f"inflated {len(out)} bytes, the TOC says {expected}")
    return out


def _version_of(number: int) -> Version | None:
    if number >= 100:
        return (number // 100, number % 100)
    if number >= 10:
        return (number // 10, number % 10)
    return None


def _parse_toc(data: bytes, start: int, toc: int, length: int, limits: Limits) -> list[TocEntry]:
    out: list[TocEntry] = []
    pos = start + toc
    end = pos + length
    package_end = end  # entries' data lies before the TOC's end
    while pos < end:
        if len(out) >= limits.max_entries:
            raise PythonFormatError(f"more than {limits.max_entries} CArchive entries")
        if pos + _TOC_ENTRY.size > end:
            raise PythonFormatError("CArchive TOC entry truncated")
        size, offset, stored, full, flag, code = _TOC_ENTRY.unpack_from(data, pos)
        if size < _TOC_ENTRY.size or pos + size > end:
            raise PythonFormatError(f"bad CArchive TOC entry size {size}")
        raw_name = data[pos + _TOC_ENTRY.size : pos + size].rstrip(b"\0")
        if start + offset + stored > package_end or flag > 1:
            raise PythonFormatError(f"CArchive entry {raw_name!r} out of bounds")
        out.append(
            TocEntry(
                raw_name.decode("utf-8", "replace"),
                code.decode("latin-1"),
                offset,
                stored,
                full,
                bool(flag),
            )
        )
        pos += size
    return out


def _try_cookie(data: bytes, pos: int, limits: Limits) -> CArchive | None:
    for layout in (_COOKIE_NEW, _COOKIE_OLD):
        if pos + layout.size > len(data):
            continue
        fields = layout.unpack_from(data, pos)
        package, toc, toc_len, pyver = fields[1:5]
        library = ""
        if layout is _COOKIE_NEW:
            raw = fields[5].rstrip(b"\0")
            if not raw or not all(32 < b < 127 for b in raw):
                continue
            library = raw.decode("ascii")
        start = pos + layout.size - package
        if start < 0 or toc + toc_len > package - layout.size:
            continue
        try:
            entries = _parse_toc(data, start, toc, toc_len, limits)
        except PythonFormatError:
            continue
        return CArchive(start, pos, layout.size, _version_of(pyver), library, tuple(entries))
    return None


def find_carchive(data: bytes, limits: Limits = DEFAULT_LIMITS) -> CArchive | None:
    """The CArchive whose cookie is nearest the end of `data`, or None. The bootloader itself
    holds the cookie bytes as a search constant, so each candidate must validate."""
    pos = len(data)
    for _ in range(limits.max_cookie_candidates):
        pos = data.rfind(COOKIE_MAGIC, 0, pos)
        if pos < 0:
            return None
        archive = _try_cookie(data, pos, limits)
        if archive is not None:
            return archive
    return None


def read_entry(data: bytes, archive: CArchive, entry: TocEntry, limits: Limits) -> bytes:
    if entry.size > limits.max_entry:
        raise PythonFormatError(f"entry of {entry.size} bytes exceeds the limit")
    begin = archive.start + entry.offset
    raw = data[begin : begin + entry.stored_size]
    if not entry.compressed:
        return raw
    return inflate(raw, limits.max_entry, entry.size)


def read_pyz(blob: bytes, name: str = "PYZ-00.pyz") -> Pyz:
    if blob[:4] != PYZ_MAGIC or len(blob) < 12:
        raise PythonFormatError("not a PYZ archive")
    info = classify(blob[4:8])
    if info is None or info.status is not MagicStatus.DECODED:
        raise PythonFormatError(f"PYZ magic {blob[4:8].hex()} is not a decoded Python version")
    toc_offset = struct.unpack_from("!i", blob, 8)[0]
    if not 12 <= toc_offset < len(blob):
        raise PythonFormatError(f"PYZ TOC offset {toc_offset} out of bounds")
    toc, _ = loads(blob, info.version, toc_offset, MARSHAL_LIMITS)
    items = list(toc.items()) if isinstance(toc, dict) else toc
    if not isinstance(items, list):
        raise PythonFormatError("PYZ TOC is not a list or dict")
    entries: list[PyzEntry] = []
    for item in items:
        if not (isinstance(item, tuple) and len(item) == 2):
            raise PythonFormatError("bad PYZ TOC item")
        key, record = item
        if isinstance(key, bytes):
            key = key.decode("utf-8", "replace")
        if not (isinstance(key, str) and isinstance(record, tuple) and len(record) == 3):
            raise PythonFormatError("bad PYZ TOC item")
        kind, offset, length = (int(v) if isinstance(v, int) else -1 for v in record)
        if kind not in PYZ_TYPES or offset < 12 or length < 0 or offset + length > len(blob):
            raise PythonFormatError(f"PYZ entry {key!r} out of bounds")
        entries.append(PyzEntry(key, PYZ_TYPES[kind], offset, length))
    return Pyz(name, info.magic, info.version, tuple(entries))


def read_pyz_entry(blob: bytes, entry: PyzEntry, limits: Limits = DEFAULT_LIMITS) -> bytes:
    """The marshalled code of one PYZ entry (no pyc header)."""
    raw = blob[entry.offset : entry.offset + entry.size]
    try:
        return inflate(raw, limits.max_entry)
    except PythonFormatError as exc:
        raise PythonFormatError(f"{exc} (encrypted PYZ?)") from exc


def read_bundle(data: bytes, limits: Limits = DEFAULT_LIMITS) -> Bundle | None:
    """The PyInstaller bundle in an executable's bytes, or None if there is none."""
    archive = find_carchive(data, limits)
    if archive is None:
        return None
    bundle = Bundle(data, archive, [], limits=limits)
    for entry in archive.entries:
        if entry.typecode not in {"z", "Z"}:
            continue
        try:
            blob = read_entry(data, archive, entry, limits)
            bundle.pyz.append(read_pyz(blob, entry.name))
            bundle.blobs[entry.name] = blob
        except PythonFormatError as exc:
            bundle.problems.append(f"{entry.name}: {exc}")
    return bundle
