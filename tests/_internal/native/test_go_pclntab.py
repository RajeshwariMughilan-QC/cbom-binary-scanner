"""Tests for Go ``pclntab`` symbol recovery (dossier 0002).

Fixtures are synthesised rather than checked in: a real Go binary is tens of
megabytes and carries someone else's licence, and the header is simple enough
to build exactly. ``_build_pclntab`` is written from the runtime's own
``pcHeader`` layout, so a drift between it and the parser is a real
disagreement about the format, not a fixture artefact.

The test that matters most is ``test_rejects_header_read_without_the_reserved_
slot``. Reading the modern header without accounting for the reserved slot
where ``textStart`` used to live yields a ``funcnameOffset`` that is really a
virtual address. On a large binary that offset can still land inside the name
table and produce convincing output — it passed on ``kubectl.exe`` and failed
on ``docker.exe`` (dossier 0002). The sanity checks are the only thing standing
between that misparse and shipped garbage, so they get a test of their own.
"""

from __future__ import annotations

import struct

import pytest

from cbom_binary_scanner._internal.native.go_pclntab import (
    GoCryptoKind,
    build_function_index,
    find_pclntab,
    is_go_binary,
    iter_function_names,
    scan_go_symbols,
)

_GO116 = 0xFFFFFFFA
_GO118 = 0xFFFFFFF0
_GO120 = 0xFFFFFFF1

# A PE image base: the value the reserved slot really holds in shipped
# binaries, and the one the classic misparse mistakes for an offset.
_TEXT_START = 0x401000
_FUNC_STRIDE = 0x40

_NAMES = (
    "go:buildid",
    "main.main",
    "crypto/ecdsa.Sign",
    "crypto/ecdsa.Verify",
    "crypto/tls.(*Conn).Handshake",
    "crypto/internal/fips140/mlkem.NewDecapsulationKey768",
    "github.com/example/app/vendor/golang.org/x/crypto/ssh.NewClient",
    "runtime.mallocgc",
)


def _build_pclntab(
    magic: int = _GO120,
    *,
    names: tuple[str, ...] = _NAMES,
    ptr_size: int = 8,
    little_endian: bool = True,
    prefix: bytes = b"",
    text_start: int = _TEXT_START,
) -> bytes:
    """A pcHeader, a funcnametab, a functab and its `_func` records, laid out
    as the Go runtime does.

    Only the fields this parser reads are meaningful; the rest are filled with
    a recognisable value so that a parser reading the wrong field produces an
    obviously wrong answer rather than a plausible one. Functions are placed
    ``_FUNC_STRIDE`` apart so an off-by-one in the address bisect lands in a
    neighbouring function rather than nowhere.
    """
    endian = "<" if little_endian else ">"
    word = "Q" if ptr_size == 8 else "I"
    has_reserved_slot = magic in (_GO118, _GO120)
    modern = has_reserved_slot  # functab/_func changed shape at the same release

    name_offsets: list[int] = []
    nametab = b""
    for name in names:
        name_offsets.append(len(nametab))
        nametab += name.encode("ascii") + b"\x00"

    # header = magic(4) + pads(4) + nfunc + nfiles [+ reserved] + 5 offsets
    n_words = 2 + (1 if has_reserved_slot else 0) + 5
    header_size = 8 + n_words * ptr_size
    funcname_offset = header_size
    cu_offset = funcname_offset + len(nametab)
    # filetab and pctab are not read by this parser; give them a byte each so
    # the layout stays honest rather than overlapping.
    pcln_offset = cu_offset + 32

    entry_size = 8 if modern else 2 * ptr_size
    func_size = 8 if modern else ptr_size + 4  # entry/entryOff + nameOff
    functab_size = (len(names) + 1) * entry_size

    functab = b""
    funcs = b""
    for index in range(len(names)):
        entry = index * _FUNC_STRIDE
        if not modern:
            entry += text_start  # pre-1.18 stores absolute addresses
        func_off = functab_size + index * func_size
        functab += struct.pack(endian + ("2I" if modern else "2" + word), entry, func_off)
        if modern:
            funcs += struct.pack(endian + "I", index * _FUNC_STRIDE)
        else:
            funcs += struct.pack(endian + word, text_start + index * _FUNC_STRIDE)
        funcs += struct.pack(endian + "i", name_offsets[index])
    # The trailing sentinel entry: where the text segment ends.
    sentinel = len(names) * _FUNC_STRIDE + (0 if modern else text_start)
    functab += struct.pack(endian + ("2I" if modern else "2" + word), sentinel, 0)

    header = struct.pack(endian + "I", magic)
    header += bytes([0, 0, 1, ptr_size])  # pad1, pad2, minLC, ptrSize
    header += struct.pack(endian + word, len(names))  # nfunc
    header += struct.pack(endian + word, 3)  # nfiles
    if has_reserved_slot:
        # The residual textStart. A PE image base — exactly the value that
        # makes the misparse look like a valid offset.
        header += struct.pack(endian + word, text_start)
    header += struct.pack(endian + word, funcname_offset)
    header += struct.pack(endian + word, cu_offset)
    header += struct.pack(endian + word, cu_offset + 16)  # filetabOffset
    header += struct.pack(endian + word, cu_offset + 24)  # pctabOffset
    header += struct.pack(endian + word, pcln_offset)

    assert len(header) == header_size, (len(header), header_size)
    body = nametab + b"\x00" * (pcln_offset - cu_offset) + functab + funcs
    return prefix + header + body


def test_finds_the_header_and_reads_every_name() -> None:
    data = _build_pclntab()

    header = find_pclntab(data)

    assert header is not None
    assert header.go_version == "go1.20+"
    assert header.ptr_size == 8
    assert header.little_endian is True
    assert header.nfunc == len(_NAMES)
    assert iter_function_names(data, header) == list(_NAMES)


def test_finds_the_header_when_it_is_not_at_offset_zero() -> None:
    """Real binaries never put it first — on PE it is not even in a named
    section, which is why locating it is a scan and not a section lookup."""
    data = _build_pclntab(prefix=b"\x00MZ\x90" * 4096)

    header = find_pclntab(data)

    assert header is not None
    assert header.offset == 4096 * 4


@pytest.mark.parametrize(
    ("magic", "expected_version"),
    [(_GO116, "go1.16-1.17"), (_GO118, "go1.18-1.19"), (_GO120, "go1.20+")],
)
def test_reads_every_supported_format_version(magic: int, expected_version: str) -> None:
    """go1.16/1.17 has no reserved slot; go1.18+ does. Getting this wrong
    shifts every offset by one word."""
    data = _build_pclntab(magic)

    header = find_pclntab(data)

    assert header is not None
    assert header.go_version == expected_version
    assert iter_function_names(data, header) == list(_NAMES)


@pytest.mark.parametrize("ptr_size", [4, 8])
@pytest.mark.parametrize("little_endian", [True, False])
def test_reads_both_pointer_widths_and_both_endiannesses(
    ptr_size: int, little_endian: bool
) -> None:
    data = _build_pclntab(ptr_size=ptr_size, little_endian=little_endian)

    header = find_pclntab(data)

    assert header is not None
    assert header.ptr_size == ptr_size
    assert header.little_endian is little_endian


def test_rejects_header_read_without_the_reserved_slot() -> None:
    """The dossier-0002 trap, as a regression test.

    Decoding a go1.20 header as though it had no reserved slot reads the
    residual ``textStart`` (0x401000) as ``funcnameOffset``. That is a virtual
    address, not an offset, and the parser must refuse it rather than follow it
    into arbitrary bytes. Here the buffer is padded well past 0x401000 so that
    the bad offset is *in range* — the bounds check alone is not what saves us.
    """
    data = _build_pclntab(_GO120) + b"\x41" * 0x402000

    header = find_pclntab(data)

    assert header is not None
    # The correct reading, not the one starting at the residual textStart.
    assert header.funcname_start == header.offset + 8 + 8 * 8
    assert iter_function_names(data, header)[0] == "go:buildid"


def test_rejects_a_chance_magic_match() -> None:
    """Four bytes is a short needle. A 40 MB binary contains many of them, so
    the pad/minLC/ptrSize and name-table checks carry the whole claim."""
    data = b"\x00" * 1024 + struct.pack("<I", _GO120) + b"\xde\xad\xbe\xef" * 1024

    assert find_pclntab(data) is None
    assert scan_go_symbols(data) == ()


def test_rejects_a_magic_followed_by_a_binary_name_table() -> None:
    """Pads and field widths can pass by chance; a name table that is not
    printable ASCII cannot."""
    data = _build_pclntab(names=tuple("\x01\x02\x03\x04\x05\x06\x07\x08" for _ in range(8)))

    header = find_pclntab(data)

    assert header is None


def test_non_go_input_yields_nothing() -> None:
    assert find_pclntab(b"\x7fELF" + b"not a go binary" * 500) is None
    assert scan_go_symbols(b"\x7fELF" + b"not a go binary" * 500) == ()
    assert is_go_binary(b"\x7fELF" + b"not a go binary" * 500) is False


def test_maps_packages_to_algorithms_and_counts_functions() -> None:
    hits = {hit.package: hit for hit in scan_go_symbols(_build_pclntab())}

    assert hits["crypto/ecdsa"].registry_ref == "ecdsa"
    assert hits["crypto/ecdsa"].kind is GoCryptoKind.ASYMMETRIC
    assert hits["crypto/ecdsa"].function_count == 2  # Sign and Verify
    assert hits["crypto/tls"].kind is GoCryptoKind.PROTOCOL
    assert hits["crypto/internal/fips140/mlkem"].kind is GoCryptoKind.POST_QUANTUM


def test_a_vendored_package_normalises_to_its_upstream_path() -> None:
    """Go vendors by copying the tree under `<module>/vendor/`, so the same
    package appears under many prefixes. One table entry must cover them all."""
    hits = {hit.package: hit for hit in scan_go_symbols(_build_pclntab())}

    assert "golang.org/x/crypto/ssh" in hits
    assert hits["golang.org/x/crypto/ssh"].registry_ref == "ssh"
    # The recovered symbol keeps its real, vendored name — the normalisation is
    # for attribution, and must not rewrite the evidence.
    assert hits["golang.org/x/crypto/ssh"].function.startswith("github.com/example/app/vendor/")


def test_one_hit_per_package_not_per_function() -> None:
    """548 `crypto/tls` records would drown the evidence list to say one
    thing; the count carries the weight instead."""
    names = ("crypto/aes.encryptBlock", *(f"crypto/aes.helper{i}" for i in range(50)))

    hits = scan_go_symbols(_build_pclntab(names=names))

    assert len(hits) == 1
    assert hits[0].function_count == 51


def test_a_package_prefix_is_not_matched_by_a_longer_package_name() -> None:
    """`crypto/ed25519internal.Foo` is not `crypto/ed25519`."""
    hits = scan_go_symbols(_build_pclntab(names=("crypto/ed25519internal.Foo",) * 8))

    assert hits == ()


def test_the_longest_matching_package_path_wins() -> None:
    """`crypto/internal/fips140/mlkem` must not be swallowed by a shorter
    prefix that also matches."""
    names = ("crypto/internal/fips140/mlkem.Encapsulate",) * 8

    hits = scan_go_symbols(_build_pclntab(names=names))

    assert len(hits) == 1
    assert hits[0].package == "crypto/internal/fips140/mlkem"
    assert hits[0].registry_ref == "ml-kem"


def test_deprecated_and_broken_primitives_are_reported() -> None:
    """A large part of the measured new yield (dossier 0002) is DES, RC4, MD5
    and SHA-1 shipped in production binaries. Silence on those is the bug."""
    names = (
        "crypto/des.cryptBlock",
        "crypto/rc4.(*Cipher).XORKeyStream",
        "crypto/md5.blockGeneric",
        "crypto/sha1.blockGeneric",
    ) * 2

    found = {hit.registry_ref for hit in scan_go_symbols(_build_pclntab(names=names))}

    assert found == {"des", "rc4", "md5", "sha-1"}


def test_a_go_binary_with_an_unreadable_pclntab_is_still_recognised_as_go() -> None:
    """Not a Go binary, versus a Go binary we could not read: different
    claims, and only the second is a coverage gap."""
    data = b"\x00" * 512 + b"\xff Go buildinf:" + b"\x08\x00" + b"\x00" * 512

    assert find_pclntab(data) is None
    assert is_go_binary(data) is True


@pytest.mark.parametrize("magic", [_GO116, _GO118, _GO120])
def test_the_function_index_recovers_every_address_and_name(magic: int) -> None:
    """`functab` entries are pointer-sized absolute addresses before go1.18 and
    uint32 offsets from textStart after, and `_func`'s `nameOff` moves with
    them. Both readings produce an index; only one produces the right one."""
    data = _build_pclntab(magic)
    header = find_pclntab(data)
    assert header is not None

    index = build_function_index(data, header)

    assert index is not None
    assert index.addresses_are_absolute is True
    assert [f.name for f in index.functions] == list(_NAMES)
    assert [f.address for f in index.functions] == [
        _TEXT_START + i * _FUNC_STRIDE for i in range(len(_NAMES))
    ]
    assert index.text_end == _TEXT_START + len(_NAMES) * _FUNC_STRIDE


def test_an_address_inside_a_function_resolves_to_it_and_not_its_neighbour() -> None:
    data = _build_pclntab()
    header = find_pclntab(data)
    assert header is not None
    index = build_function_index(data, header)
    assert index is not None

    third = index.functions[2]

    assert index.function_at(third.address) == third  # exact entry
    assert index.function_at(third.address + 1) == third  # one past
    assert index.function_at(third.address + _FUNC_STRIDE - 1) == third  # last byte
    assert index.function_at(third.address + _FUNC_STRIDE) == index.functions[3]  # next


def test_addresses_outside_the_text_segment_resolve_to_nothing() -> None:
    """Returning the nearest function for an address in `.rodata` would put a
    confident, wrong symbol on another producer's finding."""
    data = _build_pclntab()
    header = find_pclntab(data)
    assert header is not None
    index = build_function_index(data, header)
    assert index is not None

    assert index.function_at(_TEXT_START - 1) is None
    assert index.function_at(index.text_end) is None
    assert index.function_at(index.text_end + 0x1000) is None


def test_an_empty_reserved_slot_degrades_to_relative_addresses() -> None:
    """Go's source says textStart is "no longer stored". Measured across every
    shipped release through 1.23 it still is — but when a future toolchain
    stops, entry offsets remain valid *relative* to an unknown base. The
    contract is that they are reported as relative rather than silently
    presented as virtual addresses."""
    data = _build_pclntab(_GO120, text_start=0)
    header = find_pclntab(data)
    assert header is not None

    index = build_function_index(data, header)

    assert header.text_start is None
    assert index is not None
    assert index.addresses_are_absolute is False
    assert index.functions[0].address == 0  # relative to an unknown base
    # ...and a hit must not present a relative offset as an address.
    assert all(hit.address is None for hit in scan_go_symbols(data))


def test_a_truncated_functab_yields_no_index_rather_than_a_partial_one() -> None:
    """Half an index is worse than none: it would name some addresses and
    silently misname others."""
    data = _build_pclntab()
    header = find_pclntab(data)
    assert header is not None

    truncated = data[: header.offset + header.pcln_offset + 8]

    assert build_function_index(truncated, header) is None


def test_crypto_hits_carry_the_entry_address_of_their_function() -> None:
    hits = {hit.package: hit for hit in scan_go_symbols(_build_pclntab())}
    header = find_pclntab(_build_pclntab())
    assert header is not None
    index = build_function_index(_build_pclntab(), header)
    assert index is not None

    ecdsa = hits["crypto/ecdsa"]

    assert ecdsa.address is not None
    resolved = index.function_at(ecdsa.address)
    assert resolved is not None
    assert resolved.name == ecdsa.function


# --- W1 P4: vendor paths, function-level facts, go1.2 name validation --------


@pytest.mark.parametrize(
    ("name", "package"),
    [
        # the standard library vendors x/crypto with no module prefix at all
        ("vendor/golang.org/x/crypto/hkdf.Extract", "golang.org/x/crypto/hkdf"),
        (
            "github.com/docker/cli/vendor/golang.org/x/crypto/ssh.NewClient",
            "golang.org/x/crypto/ssh",
        ),
        ("golang.org/x/crypto/chacha20poly1305.New", "golang.org/x/crypto/chacha20poly1305"),
    ],
)
def test_vendored_packages_map_to_their_upstream_path(name: str, package: str) -> None:
    from cbom_binary_scanner._internal.native.go_pclntab import _package_of

    assert _package_of(name) == package


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("crypto/rsa.EncryptOAEP", "crypto/rsa.EncryptOAEP"),
        ("crypto/tls.prf12.func1", "crypto/tls.prf12"),  # a closure under it
        (
            "vendor/golang.org/x/crypto/chacha20poly1305.NewX",
            "golang.org/x/crypto/chacha20poly1305.NewX",
        ),
        ("crypto/rsa.EncryptOAEPWithLabel", None),  # a longer name is not the key
        ("crypto/sha256.New", None),
    ],
)
def test_function_level_facts_match_exact_names(name: str, key: str | None) -> None:
    from cbom_binary_scanner._internal.native.go_pclntab import _function_of

    assert _function_of(name) == key


def test_go12_names_must_read_as_names() -> None:
    """A table walk can succeed over the wrong bytes; control characters
    reject it, while go1.15's UTF-8 middle dot in local type names does not."""
    from cbom_binary_scanner._internal.native.go_pclntab import GoFunction, _names_look_real

    real = tuple(GoFunction(i, f"runtime.f{i}") for i in range(200))
    middle_dot = (*real, GoFunction(999, "net.(*dialResult\ufffd\ufffd1).Close"))
    garbage = (*real, GoFunction(999, "\x01\x02junk"))
    assert _names_look_real(middle_dot)
    assert not _names_look_real(garbage)
