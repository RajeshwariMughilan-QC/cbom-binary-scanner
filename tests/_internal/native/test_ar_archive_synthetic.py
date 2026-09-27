"""`ar_archive` against built-in-memory archives — no corpus required.

Same gap as the localization modules: this reader was tested against real
corpus archives only, so on a corpus-free run it sat at 53% and the symtab
sweep, the long-name table and every malformed-input guard were exercised by
nothing a fresh clone can run.

`_elf_builder` produces genuine ELF objects and a real `ar` container, so
these are not mocks — the same parser reads the same bytes.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.native.ar_archive import (
    ArchiveSymbols,
    is_archive,
    read_symbols,
)

from ._elf_builder import STT_FUNC, STT_OBJECT, ElfObject, Sym, ar_archive, simple_object


def test_an_archive_is_recognised_and_other_input_is_not() -> None:
    assert is_archive(ar_archive([("a.o", b"\x00")])) is True
    assert is_archive(b"\x7fELF" + b"\x00" * 64) is False
    assert is_archive(b"") is False


def test_symbols_are_recovered_from_member_symbol_tables() -> None:
    """The `.symtab` route, which sees local definitions the archive index
    never lists."""
    archive = ar_archive([("aes.o", simple_object().build())])

    found = read_symbols(archive)

    assert found.source == "symtab"
    assert {"do_encrypt", "do_decrypt", "SBOX", "local_table"} <= set(found.names)


def test_symbols_are_gathered_across_every_member() -> None:
    first = ElfObject()
    first.text(b"\x90" * 0x10)
    first.symbols = [Sym("alpha_encrypt", ".text", 0, 0x10, STT_FUNC)]

    second = ElfObject()
    second.rodata(b"\xaa" * 0x10)
    second.symbols = [Sym("BETA_TABLE", ".rodata", 0, 0x10, STT_OBJECT)]

    archive = ar_archive([("a.o", first.build()), ("b.o", second.build())])

    names = set(read_symbols(archive).names)

    assert "alpha_encrypt" in names
    assert "BETA_TABLE" in names


def test_an_odd_sized_member_is_padded_and_the_next_one_still_reads() -> None:
    """`ar` members are 2-byte aligned. Getting that wrong shifts every
    subsequent member by one byte and the chain silently ends."""
    odd = ElfObject()
    odd.text(b"\x90" * 0x11)  # odd length, forcing the pad byte
    odd.symbols = [Sym("odd_sized", ".text", 0, 0x11, STT_FUNC)]

    second = ElfObject()
    second.text(b"\x90" * 0x10)
    second.symbols = [Sym("after_the_pad", ".text", 0, 0x10, STT_FUNC)]

    archive = ar_archive([("odd.o", odd.build()), ("next.o", second.build())])

    names = set(read_symbols(archive).names)

    assert "odd_sized" in names
    assert "after_the_pad" in names, "the pad byte was mishandled"


def test_an_archive_with_no_readable_members_reports_none() -> None:
    """ "No symbols" and "could not read" must not collapse: `source` is what
    keeps a harvest's counts reconstructable."""
    found = read_symbols(ar_archive([("junk.o", b"not an elf at all")]))

    assert found.names == ()
    assert found.source == "none"


def test_a_member_with_no_symbol_table_contributes_nothing_and_does_not_raise() -> None:
    bare = ElfObject()
    bare.rodata(b"\xaa" * 32)

    found = read_symbols(ar_archive([("bare.o", bare.build())]))

    assert found.names == ()


def test_a_corrupt_size_field_stops_the_walk_rather_than_guessing() -> None:
    archive = bytearray(ar_archive([("aes.o", simple_object().build())]))
    archive[8 + 48 : 8 + 58] = b"XXXXXXXXXX"

    found = read_symbols(bytes(archive))

    assert isinstance(found, ArchiveSymbols)
    assert found.names == ()


def test_a_truncated_archive_is_handled() -> None:
    archive = ar_archive([("aes.o", simple_object().build())])

    for cut in (8, 8 + 10, 8 + 60, 8 + 60 + 16):
        found = read_symbols(archive[:cut])
        assert isinstance(found.names, tuple)


def test_non_archive_input_yields_nothing() -> None:
    for blob in (b"", b"MZ" + b"\x00" * 64, b"\x7fELF" + b"\x00" * 64):
        assert read_symbols(blob).names == ()
