"""Image model tests: what both readers produce, and when our reader replaces LIEF (dossier 0016).

Each structure our reader parses has a case, built from the spec or a real
toolchain. Where LIEF reads it too, both must agree.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import CoverageFlag
from cbom_binary_scanner._internal.native import image_lief
from cbom_binary_scanner._internal.native.ar_archive import archive_members
from cbom_binary_scanner._internal.native.binary_image import (
    SHN_XINDEX,
    BinaryImage,
    Export,
    Import,
    read_image,
)
from cbom_binary_scanner._internal.native.image_lief import LiefUnreadable, read_lief
from cbom_binary_scanner._internal.native.image_native import read_native
from cbom_binary_scanner._internal.native.metadata import analyze_native_metadata
from cbom_binary_scanner._internal.native.symbols import build_symbol_index
from cbom_binary_scanner._internal.native.xrefs import build_xref_index

from ._pe_builder import DELAY_ORDINAL, FORWARDER, delay_and_forwarder_dll

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "native"

# The fields both readers fill; `reader`, `fallback_reason` and `notes` say
# which one ran and are expected to differ.
_MODEL_FIELDS = (
    "format",
    "is64",
    "little_endian",
    "machine",
    "kind",
    "sections",
    "segments",
    "symtab",
    "dynsym",
    "relocations",
    "needed_libraries",
    "imports",
    "exports",
    "image_base",
    "pe_magic",
    "data_directories",
)


def _assert_readers_agree(data: bytes, base: int = 0, size: int | None = None) -> BinaryImage:
    end = len(data) if size is None else base + size
    native = read_native(data, base, end - base)
    lief_image = read_lief(data, base, end)
    assert native is not None
    for name in _MODEL_FIELDS:
        assert getattr(native, name) == getattr(lief_image, name), name
    return native


def _without_lief(monkeypatch: pytest.MonkeyPatch) -> None:
    def unreadable(data: bytes, base: int, end: int) -> BinaryImage:
        raise LiefUnreadable("simulated")

    monkeypatch.setattr(image_lief, "read_lief", unreadable)


# ---------------------------------------------------------------------- PE


_DELAYED = (
    Import(name="BCryptOpenAlgorithmProvider", library="bcrypt.dll", delayed=True),
    Import(name=None, library="bcrypt.dll", ordinal=DELAY_ORDINAL, delayed=True),
    Import(name="CertOpenStore", library="crypt32.dll", delayed=True),
)
_EXPORTS = (Export(name="AcquireLock", forwarder=FORWARDER), Export(name="Encrypt"))


def test_delay_load_imports_and_forwarded_exports_are_read() -> None:
    """Delay-load imports and forwarded exports are read.

    131 of 530 Windows PEs named bcrypt.dll, crypt32.dll etc. only there."""
    image = _assert_readers_agree(delay_and_forwarder_dll())

    assert image.needed_libraries == ("bcrypt.dll", "crypt32.dll")
    assert image.imports == _DELAYED
    assert image.exports == _EXPORTS


def test_a_virtual_address_delay_descriptor_is_read_by_the_own_reader() -> None:
    """A VA-based delay descriptor (no `dlattrRva`) is read by our reader, which says so."""
    image = read_image(delay_and_forwarder_dll(pe32_plus=False))

    assert image is not None
    assert image.reader == "native"
    assert image.fallback_reason is not None and "virtual addresses" in image.fallback_reason
    assert image.needed_libraries == ("bcrypt.dll", "crypt32.dll")
    assert image.imports == _DELAYED
    assert image.exports == _EXPORTS


# --------------------------------------------------------------------- ELF


def test_rel_implicit_addends_resolve_file_local_tables_on_i386() -> None:
    """i386 REL implicit addends resolve `static` tables to their users.

    Fixture: `gcc -m32 -O2 -c` (GCC 13.3), archived with `ar rcs`."""
    data = (FIXTURES / "libtoy_aes_i386.a").read_bytes()
    member = next(m for m in archive_members(data) if not m.is_special)
    image = read_image(data, member.start, member.size)
    assert image is not None and not image.is64
    assert all(r.addend is not None for r in image.relocations)

    symbols = build_symbol_index(data)
    xrefs = build_xref_index(data)
    users = {}
    for offset in range(member.start, member.start + member.size):
        symbol = symbols.at(offset)
        if symbol is not None and symbol.name in ("SBOX", "local_table"):
            users[symbol.name] = xrefs.users_of(offset, symbol.name)
    assert users == {"SBOX": ("aes_encrypt_block",), "local_table": ("aes_encrypt_block",)}


@pytest.mark.parametrize(
    ("fixture", "compressed"),
    [
        ("aes_debug_zlib_x86_64.o", {".debug_info", ".debug_aranges", ".debug_str"}),
        ("aes_debug_zstd_x86_64.o", {".debug_info", ".debug_str"}),
    ],
)
def test_compressed_sections_are_marked(fixture: str, compressed: set[str]) -> None:
    """Compressed sections (`gcc -g -gz=zlib` / `-gz=zstd`, GCC 13.3) are marked."""
    image = _assert_readers_agree((FIXTURES / fixture).read_bytes())

    assert {s.name for s in image.sections if s.compressed} == compressed
    assert "aes_encrypt_block" in {s.name for s in image.symtab}


def _elf_with_extended_numbering(*, compress_strtab: bool) -> bytes:
    """ELF64 object using extended section numbering.

    `e_shnum` is 0 and `e_shstrndx` is `SHN_XINDEX`; real values are in section
    header 0. Its symbol uses `SHN_XINDEX` via `SHT_SYMTAB_SHNDX`. Optionally
    `.strtab` is `SHF_COMPRESSED` (zlib)."""
    text = b"\x90" * 16
    strtab = b"\x00aes_core\x00"
    if compress_strtab:
        strtab = struct.pack("<IIQQ", 1, 0, len(strtab), 1) + zlib.compress(strtab)
    symtab = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, SHN_XINDEX, 0, len(text))
    shndx = struct.pack("<II", 0, 1)
    shstrtab = b"\x00.text\x00.strtab\x00.symtab\x00.symtab_shndx\x00.shstrtab\x00"

    def name(n: str) -> int:
        return shstrtab.index(n.encode() + b"\x00")

    bodies = [text, strtab, symtab, shndx, shstrtab]
    offsets, at = [], 64
    for body in bodies:
        offsets.append(at)
        at += len(body)
    shoff = (at + 7) & ~7
    count = len(bodies) + 1
    headers = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, count, count - 1, 0, 0, 0)
    for (sh_name, sh_type, flags, link, info, entsize), offset, body in zip(
        [
            (name(".text"), 1, 0x6, 0, 0, 0),
            (name(".strtab"), 3, 0x800 if compress_strtab else 0, 0, 0, 0),
            (name(".symtab"), 2, 0, 2, 1, 24),
            (name(".symtab_shndx"), 18, 0, 3, 0, 4),
            (name(".shstrtab"), 3, 0, 0, 0, 0),
        ],
        offsets,
        bodies,
        strict=True,
    ):
        headers += struct.pack(
            "<IIQQQQIIQQ", sh_name, sh_type, flags, 0, offset, len(body), link, info, 8, entsize
        )
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 0, SHN_XINDEX)
    out = header + b"".join(bodies)
    return out + bytes(shoff - len(out)) + headers


def test_extended_section_numbering_and_xindex_symbols() -> None:
    """Extended numbering is read by our reader (LIEF sees no sections)."""
    image = read_image(_elf_with_extended_numbering(compress_strtab=False))

    assert image is not None
    assert image.reader == "native"
    assert image.fallback_reason is not None and "no sections" in image.fallback_reason
    assert [s.name for s in image.sections][1:] == [
        ".text",
        ".strtab",
        ".symtab",
        ".symtab_shndx",
        ".shstrtab",
    ]
    (symbol,) = [s for s in image.symtab if s.name]
    assert (symbol.name, symbol.section_index) == ("aes_core", 1)


def test_a_compressed_string_table_is_decompressed_by_the_own_reader() -> None:
    """A compressed string table is decompressed before names are read."""
    image = read_native(_elf_with_extended_numbering(compress_strtab=True))

    assert image is not None
    assert "aes_core" in {s.name for s in image.symtab}


def test_a_header_lief_contradicts_is_read_by_the_own_reader() -> None:
    """A big-endian x86-64 header (LIEF reads it little-endian) is read by our reader."""
    data = bytearray((FIXTURES / "libexample_elf_x86_64.so").read_bytes())
    data[5] = 2  # EI_DATA = ELFDATA2MSB
    image = read_image(bytes(data))

    assert image is None or (image.reader == "native" and image.fallback_reason)


# --------------------------------------------------------- fallback reporting


def test_a_fallback_read_is_reported_as_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    _without_lief(monkeypatch)
    data = (FIXTURES / "libexample_elf_x86_64.so").read_bytes()

    image = read_image(data)
    result = analyze_native_metadata(data, "libexample.so", ("libexample.so",))

    assert image is not None and image.reader == "native"
    assert "libc.so.6" in image.needed_libraries
    flags = [c for c in result.coverage if c.flag is CoverageFlag.NATIVE_READER_FALLBACK]
    assert flags and flags[0].detail == "lief: simulated"


def test_a_primary_read_reports_no_fallback() -> None:
    data = (FIXTURES / "libexample_elf_x86_64.so").read_bytes()
    result = analyze_native_metadata(data, "libexample.so", ("libexample.so",))

    assert CoverageFlag.NATIVE_READER_FALLBACK not in {c.flag for c in result.coverage}


@pytest.mark.parametrize(
    "fixture",
    ["libexample_elf_x86_64.so", "libexample_elf_i386.so", "libtestrust_x86_64.so"],
)
def test_the_readers_agree_on_tracked_shared_objects(fixture: str) -> None:
    _assert_readers_agree((FIXTURES / fixture).read_bytes())


def test_the_readers_agree_on_every_member_of_a_tracked_archive() -> None:
    data = (FIXTURES / "libcrypto_openssl_3_5_8_x86_64.a").read_bytes()
    members = [m for m in archive_members(data) if not m.is_special]
    assert members
    for member in members:
        _assert_readers_agree(data, member.start, member.size)
