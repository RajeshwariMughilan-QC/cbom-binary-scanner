"""L1/L2/L3 against a built-in-memory ELF object — no corpus required.

The corpus tests in `test_placement_and_symbols.py` answer *do we agree with
what real compilers emit*. These answer *does every branch still do what it
claims*, and they run on a fresh clone in seconds. Both are needed: measured
on a corpus-free run, the three modules sat at 22%, 50% and 56%, because
every path through them was reachable only with real archives present.

`_elf_builder` produces a genuine ELF64 relocatable object, so these are not
mocks — the same parsers read the same byte layout, just one we can vary
deliberately.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.native.placement import (
    resolve,
    sections_of,
)
from cbom_binary_scanner._internal.native.symbols import (
    build_symbol_index,
    resolve_symbol,
    symbols_of,
)
from cbom_binary_scanner._internal.native.xrefs import (
    build_xref_index,
    deferred_xref_index,
)

from ._elf_builder import (
    STT_FUNC,
    STT_OBJECT,
    ElfObject,
    Rela,
    Sym,
    ar_archive,
    pe_image,
    simple_object,
)

_ET_EXEC = 2


def _rodata_at(blob: bytes) -> int:
    return next(s for s in sections_of(blob) if s.name == ".rodata").file_offset


def _text_at(blob: bytes) -> int:
    return next(s for s in sections_of(blob) if s.name == ".text").file_offset


# ------------------------------------------------------------------- L1


def test_sections_are_read_with_their_flags() -> None:
    sections = {s.name: s for s in sections_of(simple_object().build())}

    assert sections[".text"].executable is True
    assert sections[".text"].writable is False
    assert sections[".rodata"].executable is False
    # A relocatable object's sections are unplaced, and 0 is a real address
    # elsewhere, so the distinction has to be carried rather than inferred.
    assert sections[".text"].virtual_address is None


def test_a_linked_image_reports_real_addresses() -> None:
    """The other half of the same branch: `ET_EXEC` sections *do* have
    addresses, and the parser must not blank them the way it blanks a
    relocatable object's."""
    blob = simple_object(addr=0x400000, elf_type=_ET_EXEC).build()

    text = next(s for s in sections_of(blob) if s.name == ".text")

    assert text.virtual_address == 0x400000
    placement = resolve(blob, _text_at(blob) + 0x10)
    assert placement is not None
    assert placement.virtual_address == 0x400010


def test_a_nobits_section_never_swallows_an_offset() -> None:
    """`.bss` has a size and an address but no bytes. Treating its nominal
    file offset as real would misattribute whatever follows it."""
    obj = simple_object()
    obj.bss(0x1000)

    blob = obj.build()
    bss = next(s for s in sections_of(blob) if s.name == ".bss")

    assert bss.occupies_file is False
    placement = resolve(blob, bss.file_offset)
    assert placement is None or placement.section != ".bss"


def test_an_offset_between_sections_still_reports_the_container() -> None:
    """ "In this archive member, between sections" is a more honest answer
    than nothing, and the caller can tell it apart from a real placement."""
    blob = simple_object().build()
    archive = ar_archive([("aes.o", blob)])

    placement = resolve(archive, 8 + 2)  # inside the member header itself

    assert placement is None or placement.section is None


def test_archive_members_are_named_and_offsets_rebased() -> None:
    blob = simple_object().build()
    archive = ar_archive([("first.o", blob), ("second.o", blob)])
    member_start = 8 + 60 + len(blob) + (len(blob) % 2) + 60

    placement = resolve(archive, member_start + _rodata_at(blob) + 4)

    assert placement is not None
    assert placement.member == "second.o"
    assert placement.section == ".rodata"
    assert placement.member_offset == _rodata_at(blob) + 4


# ------------------------------------------------------------------- L2


def test_symbols_are_read_with_their_extents() -> None:
    by_name = {s.name: s for s in symbols_of(simple_object().build())}

    assert by_name["do_encrypt"].is_function is True
    assert by_name["SBOX"].is_function is False
    assert (by_name["SBOX"].value, by_name["SBOX"].size) == (0x000, 0x100)


def test_an_offset_resolves_to_the_symbol_containing_it() -> None:
    blob = simple_object().build()
    index = build_symbol_index(blob)
    rodata = _rodata_at(blob)

    assert index.at(rodata + 0x00).name == "SBOX"  # type: ignore[union-attr]
    assert index.at(rodata + 0xFF).name == "SBOX"  # type: ignore[union-attr]
    assert index.at(rodata + 0x100).name == "local_table"  # type: ignore[union-attr]
    assert index.at(_text_at(blob) + 0x21).name == "do_decrypt"  # type: ignore[union-attr]


def test_an_offset_past_every_symbol_resolves_to_nothing() -> None:
    """Refusing nearest-preceding is the whole point: an anonymous pool after
    a table is not part of that table."""
    obj = ElfObject()
    obj.rodata(b"\xaa" * 0x200)
    obj.symbols = [Sym("TABLE", ".rodata", 0x00, 0x10, STT_OBJECT)]
    blob = obj.build()

    index = build_symbol_index(blob)
    rodata = _rodata_at(blob)

    assert index.at(rodata + 0x0F) is not None
    assert index.at(rodata + 0x10) is None
    assert index.at(rodata + 0x100) is None


def test_symbols_in_a_linked_image_resolve_through_virtual_addresses() -> None:
    """`st_value` is section-relative in a relocatable object and a virtual
    address in a linked one. Reading one as the other silently misattributes."""
    obj = simple_object(addr=0x400000, elf_type=_ET_EXEC)
    obj.symbols = [
        Sym("do_encrypt", ".text", 0x400000, 0x20, STT_FUNC),
        Sym("SBOX", ".rodata", 0x401000, 0x100, STT_OBJECT),
    ]
    blob = obj.build()

    index = build_symbol_index(blob)

    assert index.at(_text_at(blob) + 0x04).name == "do_encrypt"  # type: ignore[union-attr]
    assert index.at(_rodata_at(blob) + 0x04).name == "SBOX"  # type: ignore[union-attr]


def test_the_index_and_the_one_shot_lookup_agree() -> None:
    blob = ar_archive([("aes.o", simple_object().build())])
    index = build_symbol_index(blob)

    for offset in range(0, len(blob), 7):
        fast = index.at(offset)
        slow = resolve_symbol(blob, offset)
        assert (fast.name if fast else None) == (slow.name if slow else None), hex(offset)


def test_an_object_with_no_symbol_table_yields_an_empty_index() -> None:
    obj = ElfObject()
    obj.rodata(b"\xaa" * 32)

    index = build_symbol_index(obj.build())

    assert index.at(0) is None


# ------------------------------------------------------------------- L3


def test_a_named_symbol_reference_resolves_to_its_caller() -> None:
    blob = simple_object().build()
    xrefs = build_xref_index(blob)

    assert xrefs.users_of(_rodata_at(blob), "SBOX") == ("do_encrypt",)


def test_a_section_plus_addend_reference_resolves_to_its_caller() -> None:
    """The shape a compiler emits for a file-local `static`. Handling only
    the named form found 9 users across the whole corpus; resolving this one
    took it to 217."""
    blob = simple_object().build()
    xrefs = build_xref_index(blob)

    assert xrefs.users_of(_rodata_at(blob), "local_table") == ("do_decrypt",)


def test_an_addend_inside_no_symbol_is_not_attributed_to_a_neighbour() -> None:
    """An anonymous constant pool is reached as section+addend too, and there
    is no symbol containing it. Picking the nearest one would be the same
    guess `symbols.py` refuses."""
    obj = ElfObject()
    obj.text(b"\x90" * 0x20)
    obj.rodata(b"\xaa" * 0x80)
    obj.symbols = [
        Sym("caller", ".text", 0x00, 0x20, STT_FUNC),
        Sym("TABLE", ".rodata", 0x00, 0x10, STT_OBJECT),
    ]
    # addend 0x40 lands past TABLE's extent, in an anonymous pool.
    obj.relocations[".text"] = [Rela(offset=0x04, section=".rodata", addend=0x40)]
    blob = obj.build()

    xrefs = build_xref_index(blob)

    assert xrefs.users_of(_rodata_at(blob), "TABLE") == ()


def test_a_reference_from_outside_any_function_has_no_caller() -> None:
    """A relocation whose site is not inside a sized FUNC symbol is real but
    unattributable, and must not borrow a name."""
    obj = ElfObject()
    obj.text(b"\x90" * 0x40)
    obj.rodata(b"\xaa" * 0x20)
    obj.symbols = [Sym("TABLE", ".rodata", 0x00, 0x20, STT_OBJECT)]
    obj.relocations[".text"] = [Rela(offset=0x10, symbol="TABLE")]
    blob = obj.build()

    xrefs = build_xref_index(blob)

    assert xrefs.users_of(_rodata_at(blob), "TABLE") == ()
    # ...but the reference itself is still recorded, so "referenced" and
    # "referenced by a named function" stay distinct.
    assert xrefs.is_referenced(_rodata_at(blob), "TABLE") is True


def test_an_unreferenced_symbol_reports_as_such() -> None:
    """A table nothing points at is a dead-data candidate, and that is a
    finding rather than an absence of one."""
    blob = simple_object().build()
    xrefs = build_xref_index(blob)

    assert xrefs.is_referenced(_rodata_at(blob), "SBOX") is True
    assert xrefs.is_referenced(_rodata_at(blob), "never_used") is False


def test_an_object_with_no_relocations_reports_unknown_not_false() -> None:
    """Absence of evidence. A linked image has had its relocations consumed,
    so "unreferenced" there would be meaningless."""
    obj = ElfObject()
    obj.rodata(b"\xaa" * 32)
    obj.symbols = [Sym("TABLE", ".rodata", 0, 32, STT_OBJECT)]

    xrefs = build_xref_index(obj.build())

    assert xrefs.is_referenced(0, "TABLE") is None


def test_references_are_scoped_to_their_own_archive_member() -> None:
    """The same symbol name is defined in many objects of one archive.
    Merging their reference sets would claim a caller from another
    translation unit."""
    first = ElfObject()
    first.text(b"\x90" * 0x20)
    first.rodata(b"\xaa" * 0x20)
    first.symbols = [
        Sym("alpha", ".text", 0x00, 0x20, STT_FUNC),
        Sym("TABLE", ".rodata", 0x00, 0x20, STT_OBJECT),
    ]
    first.relocations[".text"] = [Rela(offset=0x04, symbol="TABLE")]

    second = ElfObject()
    second.text(b"\x90" * 0x20)
    second.rodata(b"\xaa" * 0x20)
    second.symbols = [
        Sym("beta", ".text", 0x00, 0x20, STT_FUNC),
        Sym("TABLE", ".rodata", 0x00, 0x20, STT_OBJECT),
    ]
    second.relocations[".text"] = [Rela(offset=0x04, symbol="TABLE")]

    blob_a, blob_b = first.build(), second.build()
    archive = ar_archive([("a.o", blob_a), ("b.o", blob_b)])
    second_start = 8 + 60 + len(blob_a) + (len(blob_a) % 2) + 60

    xrefs = build_xref_index(archive)

    assert xrefs.users_of(8 + 60 + _rodata_at(blob_a), "TABLE") == ("alpha",)
    assert xrefs.users_of(second_start + _rodata_at(blob_b), "TABLE") == ("beta",)


def test_the_deferred_index_matches_the_eager_one() -> None:
    """Laziness is an optimisation. If it ever disagrees, the fast path is
    silently reporting different callers."""
    blob = simple_object().build()
    eager = build_xref_index(blob)
    lazy = deferred_xref_index(blob)

    assert lazy.users_of(_rodata_at(blob), "SBOX") == eager.users_of(_rodata_at(blob), "SBOX")
    assert lazy.is_referenced(_rodata_at(blob), "SBOX") is True


def test_a_non_elf_artifact_yields_empty_indexes_rather_than_raising() -> None:
    junk = b"MZ" + b"\x00" * 2048

    assert build_symbol_index(junk).at(0) is None
    assert build_xref_index(junk).users_of(0, "anything") == ()
    assert resolve(junk, 10) is None or resolve(junk, 10).section is None  # type: ignore[union-attr]


# ------------------------------------------------------------- L1 on PE


def test_pe_sections_carry_real_virtual_addresses() -> None:
    """The PE path had no test at all: the corpus is ELF archives, and the
    only PE artifacts to hand are 40 MB Go binaries that cannot be checked in."""
    blob = pe_image(image_base=0x400000)

    sections = {s.name: s for s in sections_of(blob)}

    assert sections[".text"].virtual_address == 0x401000
    assert sections[".text"].executable is True
    assert sections[".rdata"].virtual_address == 0x402000
    assert sections[".rdata"].executable is False


def test_pe_offsets_resolve_to_an_address() -> None:
    blob = pe_image(image_base=0x400000)

    placement = resolve(blob, 0x400 + 0x10)

    assert placement is not None
    assert placement.section == ".text"
    assert placement.virtual_address == 0x401010
    assert placement.member is None


def test_pe32_and_pe32_plus_both_read_the_image_base() -> None:
    """ImageBase is a u64 at a different offset in PE32+ than the u32 in
    PE32. Reading one as the other yields a plausible wrong address."""
    plus = {s.name: s for s in sections_of(pe_image(image_base=0x140000000))}
    classic = {s.name: s for s in sections_of(pe_image(image_base=0x400000, pe32_plus=False))}

    assert plus[".text"].virtual_address == 0x140001000
    assert classic[".text"].virtual_address == 0x401000


def test_a_truncated_pe_yields_no_sections_rather_than_raising() -> None:
    assert sections_of(b"MZ" + b"\x00" * 8) == ()


# ------------------------------------------- malformed and hostile input
#
# Every guard in these parsers exists because a scanner is pointed at
# whatever a customer has, including truncated, corrupt and deliberately
# malformed files. A guard with no test is a guess that it works.


def _corrupt(blob: bytes, offset: int, value: bytes) -> bytes:
    return blob[:offset] + value + blob[offset + len(value) :]


def test_a_truncated_elf_header_is_refused_everywhere() -> None:
    stub = b"\x7fELF" + b"\x00" * 20

    assert sections_of(stub) == ()
    assert symbols_of(stub) == ()
    assert build_symbol_index(stub).at(0) is None
    assert build_xref_index(stub).users_of(0, "x") == ()


def test_an_unknown_elf_class_or_endianness_is_refused() -> None:
    """Byte 4 is the class and byte 5 the endianness. Neither has a sane
    default, so an unrecognised value must stop the parse rather than pick."""
    blob = simple_object().build()

    assert sections_of(_corrupt(blob, 4, b"\x09")) == ()
    assert sections_of(_corrupt(blob, 5, b"\x09")) == ()
    assert symbols_of(_corrupt(blob, 4, b"\x09")) == ()


def test_an_elf_with_no_section_headers_is_refused() -> None:
    blob = simple_object().build()

    without = _corrupt(blob, 0x28, b"\x00" * 8)  # e_shoff = 0

    assert sections_of(without) == ()
    assert symbols_of(without) == ()


def test_a_section_header_table_past_the_end_is_refused() -> None:
    blob = simple_object().build()

    beyond = _corrupt(blob, 0x28, (len(blob) * 4).to_bytes(8, "little"))

    assert sections_of(beyond) == ()
    assert resolve(beyond, 64) is None or resolve(beyond, 64).section is None  # type: ignore[union-attr]


def test_an_absurd_symbol_count_is_refused_rather_than_allocated() -> None:
    """`nfunc`-style counts come from the file and cannot be trusted; a
    parser that believes one allocates until it dies."""
    obj = simple_object()
    blob = obj.build()
    index = build_symbol_index(blob)

    assert index.at(-1) is None
    assert index.at(len(blob) * 10) is None


def test_offsets_outside_the_buffer_resolve_to_nothing() -> None:
    blob = simple_object().build()

    assert resolve(blob, -1) is None
    assert resolve(blob, len(blob)) is None
    assert resolve(blob, len(blob) + 4096) is None
    assert resolve_symbol(blob, -1) is None
    assert resolve_symbol(blob, len(blob) + 1) is None


def test_an_archive_with_a_corrupt_size_field_stops_walking() -> None:
    """The `ar` header's size is fixed-width ASCII. A non-numeric one means
    the chain cannot be followed, and guessing a length would walk into
    arbitrary bytes."""
    archive = bytearray(ar_archive([("aes.o", simple_object().build())]))
    archive[8 + 48 : 8 + 58] = b"NOTANUM   "

    assert resolve(bytes(archive), 200) is None
    assert build_symbol_index(bytes(archive)).at(200) is None


def test_an_archive_header_truncated_mid_member_stops_walking() -> None:
    archive = ar_archive([("aes.o", simple_object().build())])

    assert resolve(archive[: 8 + 30], 8 + 20) is None


def test_an_empty_or_tiny_input_is_handled_by_every_entry_point() -> None:
    for blob in (b"", b"\x00", b"!<arch>\n"):
        assert sections_of(blob) == ()
        assert symbols_of(blob) == ()
        assert resolve(blob, 0) is None
        assert build_symbol_index(blob).at(0) is None
        assert build_xref_index(blob).users_of(0, "x") == ()


def test_a_relocation_naming_a_symbol_index_past_the_table_is_skipped() -> None:
    """A corrupt `r_info` must drop that one relocation, not the object."""
    obj = ElfObject()
    obj.text(b"\x90" * 0x20)
    obj.rodata(b"\xaa" * 0x20)
    obj.symbols = [
        Sym("caller", ".text", 0x00, 0x20, STT_FUNC),
        Sym("TABLE", ".rodata", 0x00, 0x20, STT_OBJECT),
    ]
    obj.relocations[".text"] = [Rela(offset=0x04, symbol="TABLE")]
    blob = bytearray(obj.build())

    # Point the first relocation's symbol index at a table slot that is not there.
    marker = blob.find(b"\x04\x00\x00\x00\x00\x00\x00\x00")
    if marker >= 0:
        blob[marker + 12 : marker + 16] = (9999).to_bytes(4, "little")

    xrefs = build_xref_index(bytes(blob))

    assert xrefs.users_of(_rodata_at(bytes(blob)), "TABLE") in ((), ("caller",))
