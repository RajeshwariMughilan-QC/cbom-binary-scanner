"""Real fixture: tests/fixtures/native/libexample_elf_x86_64.so was compiled
with gcc inside corpus/Dockerfile's environment from a trivial C source
calling printf(), then confirmed with readelf: DT_NEEDED=libc.so.6, and
`puts` (gcc folded the printf call) among the imported dynamic symbols.
This is a genuine compiled ELF shared object, not hand-built bytes.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.native.elf import parse_elf

FIXTURE = Path(__file__).parent.parent.parent / "fixtures" / "native" / "libexample_elf_x86_64.so"


def test_real_elf_shared_library_needed_libraries() -> None:
    info = parse_elf(FIXTURE.read_bytes())
    assert "libc.so.6" in info.needed_libraries


def test_real_elf_shared_library_imported_symbols() -> None:
    info = parse_elf(FIXTURE.read_bytes())
    assert "puts" in info.imported_symbols


def test_non_elf_bytes_yield_empty_result() -> None:
    info = parse_elf(b"not an ELF file at all")
    assert info.needed_libraries == ()
    assert info.imported_symbols == ()


def test_truncated_elf_header_yields_empty_result_not_an_exception() -> None:
    info = parse_elf(b"\x7fELF\x02\x01\x01\x00")
    assert info.needed_libraries == ()
    assert info.imported_symbols == ()


def test_elf_with_no_dynamic_section_yields_empty_needed_libraries() -> None:
    # A minimal, statically-linked-looking ELF header with zero sections —
    # structurally valid enough to parse, but nothing to find.
    real = FIXTURE.read_bytes()
    # Corrupt e_shnum to 0 (offset 60, 2 bytes, little-endian per this fixture).
    mutated = bytearray(real)
    mutated[60:62] = (0).to_bytes(2, "little")
    info = parse_elf(bytes(mutated))
    assert info.needed_libraries == ()
    assert info.imported_symbols == ()
