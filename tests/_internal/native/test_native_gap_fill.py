"""Edge branches of the two modules the `coverage-gaps` branch added first
(`native/functions.py` and `native/instruction_constants.py`) that the corpus and
synthetic-section tests do not reach: image-architecture detection for every
container, and the DWARF encodings an `.eh_frame` reader must refuse rather than guess."""

from __future__ import annotations

import struct

import pytest

from cbom_binary_scanner._internal.native.functions import _EhFrameReader
from cbom_binary_scanner._internal.native.instruction_constants import _arch_of

_ELF_HEAD = b"\x7fELF\x02\x01\x01" + b"\x00" * 9


def _elf(machine: int, *, little: bool = True) -> bytes:
    head = bytearray(_ELF_HEAD + b"\x00" * 8)
    head[5] = 1 if little else 2
    head[16:20] = struct.pack("<HH" if little else ">HH", 2, machine)
    return bytes(head).ljust(64, b"\x00")


def _pe(machine: int, *, signature: bytes = b"PE\x00\x00") -> bytes:
    image = bytearray(0x40)
    image[0:2] = b"MZ"
    image[0x3C:0x40] = struct.pack("<I", 0x40)  # e_lfanew
    image += signature + struct.pack("<H", machine)
    return bytes(image).ljust(0x100, b"\x00")


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        (_elf(62), [("x64", 64)]),
        (_elf(183), [("arm64", 64)]),
        (_elf(40), [("arm", 32), ("thumb", 32)]),  # Arm32 may be Arm or Thumb: try both
        (_elf(62, little=False), []),  # big-endian: no decoder wired
        (_elf(0x1234), []),  # a machine this scanner does not decode
        (_pe(0x8664), [("x64", 64)]),
        (_pe(0xAA64), [("arm64", 64)]),
        (_pe(0x8664, signature=b"XX\x00\x00"), []),  # MZ but no PE header
        (_pe(0x9999), []),
        (b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C) + b"\x00" * 24, [("arm64", 64)]),
        (b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0xDEAD) + b"\x00" * 24, []),
        (b"\x7fELF", []),  # truncated header
        (b"MZ", []),
        (b"", []),
        (b"\x00\x01\x02\x03" * 100, []),
    ],
    ids=lambda v: f"{len(v)}b" if isinstance(v, bytes) else "expected",
)
def test_architecture_detection(image: bytes, expected: list[tuple[str, int]]) -> None:
    found = [(a.name, a.bits) for a in _arch_of(image)]
    assert found == expected


def _reader(
    data: bytes, *, end: int | None = None, endian: str = "<", base: int | None = None
) -> _EhFrameReader:
    return _EhFrameReader(
        data=data,
        end=len(data) if end is None else end,
        frame_offset=0,
        frame_address=0x1000,
        data_base=base,
        endian=endian,
        address_size=8,
    )


def test_leb128_unsigned_signed_and_bounded() -> None:
    reader = _reader(bytes([0xE5, 0x8E, 0x26, 0x7F, 0x80, 0x80]))
    assert reader._leb(0, signed=False) == (624485, 3)  # the DWARF spec's own ULEB128 example
    assert reader._leb(3, signed=True) == (-1, 4)  # 0x7f as SLEB128
    assert reader._leb(4, signed=False) is None  # runs off the end of the section
    assert reader._leb(100, signed=False) is None
    assert _reader(b"\x80" * 20)._leb(0, signed=False) is None  # unterminated: capped, not walked


def test_integer_reads_are_bounds_checked_and_honour_endianness() -> None:
    little = _reader(b"\x01\x02\x03\x04")
    assert little._uint(0, 4) == 0x04030201
    assert _reader(b"\x01\x02\x03\x04", endian=">")._uint(0, 4) == 0x01020304
    assert little._uint(2, 4) is None and little._uint(-1, 2) is None
    assert _reader(b"\xff\xff")._uint(0, 2, signed=True) == -1


@pytest.mark.parametrize(
    ("encoding", "data", "base", "expected"),
    [
        (0x00, struct.pack("<Q", 0x401000), None, 0x401000),  # absptr
        (0x03, struct.pack("<I", 0x1234), None, 0x1234),  # udata4
        (0x1B, struct.pack("<i", 0x100), None, 0x1000 + 0x100),  # pcrel|sdata4: relative to here
        (0x3B, struct.pack("<i", 0x10), 0x2000, 0x2010),  # datarel|sdata4 with a data base
        (0x3B, struct.pack("<i", 0x10), None, None),  # datarel with no base: refused
        (0x1B | 0x80, struct.pack("<i", 0), None, None),  # indirect: refused
        (0x2B, struct.pack("<i", 0), None, None),  # textrel: never guessed
        (0x0F, b"\x00" * 8, None, None),  # an undefined value format
        (0xFF, b"\x00" * 8, None, None),  # DW_EH_PE_omit
    ],
)
def test_eh_pointer_encodings(
    encoding: int, data: bytes, base: int | None, expected: int | None
) -> None:
    result = _reader(data, base=base)._encoded(0, encoding, apply=True)
    assert (None if result is None else result[0]) == expected


def test_pc_range_uses_the_format_but_is_never_relocated() -> None:
    reader = _reader(struct.pack("<i", 0x40))
    assert reader._encoded(0, 0x1B, apply=False) == (0x40, 4)  # pcrel format, no pcrel applied


def test_uleb_encoded_value() -> None:
    assert _reader(bytes([0x7F]))._encoded(0, 0x01, apply=False) == (0x7F, 1)
    assert _reader(bytes([0x7F]))._encoded(0, 0x09, apply=False) == (-1, 1)  # sleb128
