"""Function-boundary recovery: synthetic layouts for every branch, then real
binaries for the claim that matters — that the scopes match what the symbol
table would have said, had it not been stripped.

The synthetic `.eh_frame` and `.pdata` bytes are assembled here by hand from
the LSB and PE/COFF layouts rather than by a toolchain, for the reason
`_elf_builder` gives: a test that needs `gcc` does not run on a fresh clone.
The held-out executables then check the same parser against real compiler
output.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cbom_binary_scanner._internal.native.functions import (
    FunctionScope,
    function_scopes,
)
from cbom_binary_scanner._internal.native.placement import sections_of
from cbom_binary_scanner._internal.native.symbols import symbols_of

from ._elf_builder import ElfObject, ar_archive, pe_image, simple_object

_ET_EXEC = 2
_ET_DYN = 3
_SHT_PROGBITS = 1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4

_TEXT_ADDR = 0x401000
_FRAME_ADDR = 0x402000

# DW_EH_PE encodings used below.
_PCREL_SDATA4 = 0x1B
_ABSPTR = 0x00
_UDATA4 = 0x03
_UDATA8 = 0x04
_SDATA8 = 0x0C
_DATAREL_SDATA4 = 0x3B

_HELDOUT = Path(r"E:\QClairVoyance\_audit_tmp\benchmark\heldout")
_CORPUS = Path(r"E:\QClairVoyance\binary_analyzer\corpus\build")
_SYSTEM32 = Path(r"C:\Windows\System32")


# ------------------------------------------------------------ eh_frame bytes


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _record(body: bytes, endian: str, *, wide: bool) -> bytes:
    if wide:
        return struct.pack(f"{endian}IQ", 0xFFFFFFFF, len(body)) + body
    return struct.pack(f"{endian}I", len(body)) + body


def _pointer(value: int, encoding: int, endian: str, address_size: int) -> bytes:
    fmt = {
        _ABSPTR: "Q" if address_size == 8 else "I",
        _UDATA4: "I",
        _UDATA8: "Q",
        _SDATA8: "q",
        0x0B: "i",
    }[encoding & 0x0F]
    return struct.pack(f"{endian}{fmt}", value)


def eh_frame(
    functions: list[tuple[int, int]],
    *,
    frame_addr: int = _FRAME_ADDR,
    encoding: int = _PCREL_SDATA4,
    augmentation: bytes = b"zR",
    endian: str = "<",
    wide: bool = False,
    address_size: int = 8,
    data_base: int = 0,
) -> bytes:
    """One CIE followed by an FDE per ``(address, length)``, then the zero
    terminator — the layout GCC emits."""
    aug_data = b""
    for letter in augmentation[1:]:
        if letter == ord("P"):
            # Indirect pcrel sdata4 personality pointer, the GCC default.
            aug_data += b"\x9b" + struct.pack(f"{endian}i", 0x1234)
        elif letter == ord("L"):
            aug_data += bytes([_PCREL_SDATA4])
        elif letter == ord("R"):
            aug_data += bytes([encoding])
    cie_body = (
        struct.pack(f"{endian}I", 0)
        + b"\x01"
        + augmentation
        + b"\x00"
        + _uleb(1)  # code alignment
        + b"\x78"  # data alignment, sleb128 -8
        + b"\x10"  # return address register
    )
    if augmentation.startswith(b"z"):
        cie_body += _uleb(len(aug_data)) + aug_data
    cie_body += b"\x00" * ((-len(cie_body)) % 4)  # DW_CFA_nop padding
    out = _record(cie_body, endian, wide=wide)

    for address, length in functions:
        header = 12 if wide else 4
        pointer_field = len(out) + header  # where the CIE pointer sits
        begin_field = pointer_field + 4
        value = address
        if encoding & 0x70 == 0x10:
            value = address - (frame_addr + begin_field)
        elif encoding & 0x70 == 0x30:
            value = address - data_base
        body = (
            struct.pack(f"{endian}I", pointer_field)  # back to the CIE at 0
            + _pointer(value, encoding, endian, address_size)
            + _pointer(length, encoding & 0x0F, endian, address_size)
        )
        if augmentation.startswith(b"z"):
            body += _uleb(0)
        out += _record(body, endian, wide=wide)
    return out + b"\x00\x00\x00\x00"


def _linked(
    frame: bytes,
    *,
    text_size: int = 0x100,
    little_endian: bool = True,
    elf_type: int = _ET_EXEC,
    got: int | None = None,
) -> bytes:
    obj = ElfObject(elf_type=elf_type, little_endian=little_endian)
    obj.text(b"\xcc" * text_size, addr=_TEXT_ADDR)
    obj.add(".eh_frame", _SHT_PROGBITS, flags=_SHF_ALLOC, data=frame, addr=_FRAME_ADDR)
    if got is not None:
        obj.add(".got", _SHT_PROGBITS, flags=_SHF_ALLOC | 0x1, data=b"\x00" * 8, addr=got)
    return obj.build()


def _text_offset(blob: bytes) -> int:
    return next(s for s in sections_of(blob) if s.name == ".text").file_offset


def _elf32(sections: list[tuple[str, int, int, bytes]], *, endian: str = "<") -> bytes:
    """A minimal ELF32 ET_EXEC: ``(name, flags, addr, data)`` per section.
    `_elf_builder` only writes ELF64, and only section headers matter here."""
    names = b"\x00"
    name_offsets = []
    for name, *_ in sections:
        name_offsets.append(len(names))
        names += name.encode() + b"\x00"
    shstr_name = len(names)
    names += b".shstrtab\x00"
    body = b""
    cursor = 52
    placed = []
    for _, _, _, data in sections:
        placed.append(cursor)
        body += data
        cursor += len(data)
    names_at = cursor
    body += names
    body += b"\x00" * ((-len(body)) % 4)
    shoff = 52 + len(body)
    headers = b"\x00" * 40
    for (_, flags, addr, data), name_off, offset in zip(
        sections, name_offsets, placed, strict=True
    ):
        headers += struct.pack(
            f"{endian}10I", name_off, 1, flags, addr, offset, len(data), 0, 0, 4, 0
        )
    headers += struct.pack(f"{endian}10I", shstr_name, 3, 0, 0, names_at, len(names), 0, 0, 1, 0)
    ident = b"\x7fELF" + bytes([1, 1 if endian == "<" else 2, 1]) + b"\x00" * 9
    header = ident + struct.pack(
        f"{endian}HHIIIIIHHHHHH", _ET_EXEC, 3, 1, 0, 0, shoff, 0, 52, 0, 0, 40,
        len(sections) + 2, len(sections) + 1,  # NULL + sections + .shstrtab
    )  # fmt: skip
    return header + body + headers


# ----------------------------------------------------------------- eh_frame


def test_a_cie_and_two_pcrel_fdes_become_two_scopes() -> None:
    blob = _linked(eh_frame([(_TEXT_ADDR, 0x20), (_TEXT_ADDR + 0x40, 0x30)]))
    text = _text_offset(blob)

    assert function_scopes(blob) == (
        FunctionScope(text, text + 0x20, "eh_frame"),
        FunctionScope(text + 0x40, text + 0x70, "eh_frame"),
    )


def test_the_64_bit_length_escape_is_followed() -> None:
    blob = _linked(eh_frame([(_TEXT_ADDR + 0x10, 0x10)], wide=True))
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text + 0x10, text + 0x20, "eh_frame"),)


def test_zplr_augmentation_skips_personality_and_lsda() -> None:
    """C++ CIEs carry a personality pointer before the 'R' byte; its width
    depends on its own encoding, so it has to be decoded, not skipped blind."""
    blob = _linked(eh_frame([(_TEXT_ADDR + 8, 0x18)], augmentation=b"zPLR"))
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text + 8, text + 0x20, "eh_frame"),)


@pytest.mark.parametrize("encoding", [_ABSPTR, _UDATA4, _UDATA8, _SDATA8])
def test_absolute_encodings(encoding: int) -> None:
    blob = _linked(eh_frame([(_TEXT_ADDR + 0x80, 0x10)], encoding=encoding), elf_type=_ET_DYN)
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text + 0x80, text + 0x90, "eh_frame"),)


def test_a_cie_without_augmentation_means_absptr() -> None:
    blob = _linked(eh_frame([(_TEXT_ADDR, 0x10)], encoding=_ABSPTR, augmentation=b""))
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text, text + 0x10, "eh_frame"),)


def test_datarel_is_relative_to_the_got() -> None:
    got = 0x403000
    frame = eh_frame([(_TEXT_ADDR + 4, 0x8)], encoding=_DATAREL_SDATA4, data_base=got)
    with_got = _linked(frame, got=got)
    text = _text_offset(with_got)

    assert function_scopes(with_got) == (FunctionScope(text + 4, text + 12, "eh_frame"),)
    # No GOT, no base: the FDE is unusable and the section fallback applies.
    without = _linked(frame)
    assert [s.source for s in function_scopes(without)] == ["section"]


def test_big_endian_elf64() -> None:
    blob = _linked(eh_frame([(_TEXT_ADDR, 0x20)], endian=">"), little_endian=False)
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text, text + 0x20, "eh_frame"),)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_elf32(endian: str) -> None:
    frame = eh_frame([(_TEXT_ADDR + 0x10, 0x20)], encoding=_ABSPTR, endian=endian, address_size=4)
    blob = _elf32(
        [
            (".text", _SHF_ALLOC | _SHF_EXECINSTR, _TEXT_ADDR, b"\x90" * 0x40),
            (".eh_frame", _SHF_ALLOC, _FRAME_ADDR, frame),
        ],
        endian=endian,
    )
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text + 0x10, text + 0x30, "eh_frame"),)


def test_scopes_are_clipped_sorted_and_deduplicated() -> None:
    blob = _linked(
        eh_frame(
            [
                (_TEXT_ADDR + 0xF0, 0x1000),  # runs past .text: clipped
                (_TEXT_ADDR, 0x10),
                (_TEXT_ADDR, 0x10),  # duplicate
                (_TEXT_ADDR + 0x5000, 0x10),  # outside any code: dropped
                (_TEXT_ADDR + 0x20, 0),  # empty: dropped
            ]
        )
    )
    text = _text_offset(blob)

    assert function_scopes(blob) == (
        FunctionScope(text, text + 0x10, "eh_frame"),
        FunctionScope(text + 0xF0, text + 0x100, "eh_frame"),
    )


def test_unusable_unwind_tables_fall_back_to_the_section() -> None:
    blob = _linked(eh_frame([(_TEXT_ADDR + 0x5000, 0x10)]))
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text, text + 0x100, "section"),)


# ----------------------------------------------------------------- fallback


def test_a_relocatable_object_gets_one_scope_per_executable_section() -> None:
    blob = simple_object().build()
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text, text + 0x40, "section"),)


def test_archive_scopes_are_in_whole_archive_offsets() -> None:
    first = simple_object().build()
    second = ElfObject()
    second.text(b"\xc3" * 0x11)  # odd size: the next member needs padding
    archive = ar_archive([("a.o", first), ("odd.o", second.build()), ("c.o", first)])

    scopes = function_scopes(archive)

    assert len(scopes) == 3
    assert all(s.source == "section" for s in scopes)
    assert [archive[s.start : s.end] for s in scopes] == [
        b"\x90" * 0x40,
        b"\xc3" * 0x11,
        b"\x90" * 0x40,
    ]


def test_unknown_formats_and_empty_input_have_no_scopes() -> None:
    assert function_scopes(b"") == ()
    assert function_scopes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64) == ()


# --------------------------------------------------------------------- pdata


def _pe_with_pdata(entries: list[tuple[int, int]], *, machine: int = 0x8664) -> bytes:
    """`pe_image` plus an exception directory in a `.pdata` section."""
    blob = bytearray(
        pe_image(
            sections=(
                (".text", 0x1000, 0x400, 0x200),
                (".pdata", 0x2000, 0x600, 0x200),
            )
        )
    )
    optional = 0x80 + 24
    struct.pack_into("<H", blob, 0x80 + 4, machine)
    struct.pack_into("<I", blob, optional + 108, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", blob, optional + 112 + 3 * 8, 0x2000, 12 * len(entries))
    for index, (begin, end) in enumerate(entries):
        struct.pack_into("<III", blob, 0x600 + 12 * index, begin, end, 0x3000)
    return bytes(blob)


def test_pdata_entries_become_scopes() -> None:
    blob = _pe_with_pdata([(0x1010, 0x1030), (0x1000, 0x1010), (0x1100, 0x1300), (0x1050, 0x1040)])

    assert function_scopes(blob) == (
        FunctionScope(0x400, 0x410, "pdata"),
        FunctionScope(0x410, 0x430, "pdata"),
        FunctionScope(0x500, 0x600, "pdata"),  # clipped to .text's raw size
    )


def test_a_pe_without_usable_pdata_falls_back() -> None:
    for blob in (
        _pe_with_pdata([]),
        _pe_with_pdata([(0x1000, 0x1010)], machine=0xAA64),  # ARM64's format differs
        pe_image(pe32_plus=False),
    ):
        assert function_scopes(blob) == (FunctionScope(0x400, 0x600, "section"),)


# ---------------------------------------------------------------- malformed


def _samples() -> list[bytes]:
    frame = eh_frame([(_TEXT_ADDR, 0x20), (_TEXT_ADDR + 0x40, 0x30)], augmentation=b"zPLR")
    return [
        _linked(frame),
        _linked(eh_frame([(_TEXT_ADDR, 0x20)], wide=True)),
        _pe_with_pdata([(0x1000, 0x1010), (0x1010, 0x1030)]),
        ar_archive([("a.o", simple_object().build())]),
    ]


def test_truncation_never_raises() -> None:
    for sample in _samples():
        for cut in range(len(sample)):
            for scope in function_scopes(sample[:cut]):
                assert 0 <= scope.start < scope.end <= cut


@settings(max_examples=300, deadline=None)
@given(
    which=st.integers(0, 3),
    edits=st.lists(st.tuples(st.integers(0, 1 << 16), st.integers(0, 255)), max_size=24),
)
def test_corruption_never_raises(which: int, edits: list[tuple[int, int]]) -> None:
    blob = bytearray(_samples()[which])
    for position, value in edits:
        blob[position % len(blob)] = value

    scopes = function_scopes(bytes(blob))

    assert list(scopes) == sorted(scopes, key=lambda s: (s.start, s.end))
    assert all(0 <= s.start < s.end <= len(blob) for s in scopes)


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=512))
def test_arbitrary_bytes_behind_a_magic_never_raise(tail: bytes) -> None:
    for magic in (b"\x7fELF\x02\x01", b"\x7fELF\x01\x02", b"MZ", b"!<arch>\n"):
        function_scopes(magic + tail)


def test_an_fde_pointing_at_garbage_is_skipped() -> None:
    frame = bytearray(eh_frame([(_TEXT_ADDR, 0x20), (_TEXT_ADDR + 0x40, 0x10)]))
    # The first FDE's CIE pointer starts 4 bytes after the CIE record; send it
    # backwards past the start of the section.
    cie_len = struct.unpack_from("<I", frame, 0)[0]
    struct.pack_into("<I", frame, 4 + cie_len + 4, 0x7FFFFFFF)
    blob = _linked(bytes(frame))
    text = _text_offset(blob)

    assert function_scopes(blob) == (FunctionScope(text + 0x40, text + 0x50, "eh_frame"),)


# -------------------------------------------------------------------- real


def _pairs() -> list[tuple[Path, Path]]:
    if not (_HELDOUT / "bin").is_dir():
        return []
    return [
        (path, _HELDOUT / "unstripped" / path.name)
        for path in sorted((_HELDOUT / "bin").iterdir())
        if (_HELDOUT / "unstripped" / path.name).is_file()
    ]


def _function_starts(unstripped: bytes) -> set[int]:
    code = [s for s in sections_of(unstripped) if s.executable and s.virtual_address is not None]
    starts = set()
    for symbol in symbols_of(unstripped):
        if not symbol.is_function or symbol.size <= 0:
            continue
        for section in code:
            assert section.virtual_address is not None
            if section.virtual_address <= symbol.value < section.virtual_address + section.size:
                starts.add(section.file_offset + symbol.value - section.virtual_address)
    return starts


@pytest.mark.skipif(len(_pairs()) < 6, reason="held-out benchmark executables not present")
def test_eh_frame_starts_match_the_unstripped_symbol_table() -> None:
    """Measured 2026-10-02 on 46 gcc -O0/-O2 executables: precision 0.997,
    recall 0.998 over 48,226 STT_FUNC starts. The misses are the PLT stubs
    (an FDE with no symbol) and a few hand-written assembly routines whose
    CFI starts at an alignment pad; the floors leave room for neither to
    grow unnoticed."""
    hits = found = truth_total = 0
    for stripped, unstripped in _pairs():
        truth = _function_starts(unstripped.read_bytes())
        scopes = function_scopes(stripped.read_bytes())
        assert scopes and all(s.source == "eh_frame" for s in scopes), stripped.name
        starts = {s.start for s in scopes}
        hits += len(starts & truth)
        found += len(starts)
        truth_total += len(truth)
    assert hits / found > 0.99
    assert hits / truth_total > 0.99


@pytest.mark.skipif(
    not (_SYSTEM32 / "ntdll.dll").is_file(), reason="needs a Windows System32 directory"
)
def test_a_real_x64_dll_yields_thousands_of_pdata_scopes() -> None:
    for name, floor in (("ntdll.dll", 3000), ("bcryptprimitives.dll", 1000)):
        path = _SYSTEM32 / name
        if not path.is_file():
            continue
        scopes = function_scopes(path.read_bytes())
        assert len(scopes) > floor, name
        assert {s.source for s in scopes} == {"pdata"}


_ARCHIVES = sorted(_CORPUS.rglob("*.a")) if _CORPUS.is_dir() else []


@pytest.mark.skipif(not _ARCHIVES, reason="Phase 0 corpus not built locally")
def test_real_archives_get_member_section_scopes() -> None:
    for path in _ARCHIVES[:4]:
        data = path.read_bytes()
        scopes = function_scopes(data)
        assert scopes, path.name
        assert all(s.source == "section" and s.end <= len(data) for s in scopes)
