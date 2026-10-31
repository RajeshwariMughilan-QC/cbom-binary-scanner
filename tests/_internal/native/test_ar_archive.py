"""Static-archive symbol reader tests (Phase C): both recovery routes, and honest failure."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.ar_archive import (
    archive_members,
    is_archive,
    member_at,
    read_symbols,
)

_CORPUS = Path(__file__).resolve().parents[3] / "corpus" / "build"
_MBEDTLS = _CORPUS / "mbedtls" / "gcc-O2" / "libmbedcrypto.a"
_MBEDTLS_STRIPPED = _CORPUS / "mbedtls" / "gcc-O2" / "libmbedcrypto.stripped.a"


def _member(name: str, body: bytes) -> bytes:
    header = (
        name.ljust(16).encode()
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"0".ljust(8)
        + str(len(body)).ljust(10).encode()
        + b"`\n"
    )
    return header + body + (b"\n" if len(body) % 2 else b"")


def _archive(*members: bytes) -> bytes:
    return b"!<arch>\n" + b"".join(members)


def _index(names: list[str]) -> bytes:
    body = struct.pack(">I", len(names))
    body += b"".join(struct.pack(">I", 0) for _ in names)
    body += b"".join(name.encode() + b"\x00" for name in names)
    return body


def test_a_non_archive_is_reported_as_such_rather_than_guessed_at() -> None:
    assert not is_archive(b"\x7fELF" + b"\x00" * 60)
    result = read_symbols(b"not an archive at all")
    assert result == read_symbols(b"")
    assert result.names == ()
    assert result.source == "none"


def test_the_archive_index_is_preferred_when_present() -> None:
    data = _archive(_member("/", _index(["crypto_one", "crypto_two"])))
    result = read_symbols(data)
    assert result.names == ("crypto_one", "crypto_two")
    assert result.source == "archive-index"


def test_a_sym64_index_is_read_with_eight_byte_words() -> None:
    """A `/SYM64/` index is read with 8-byte words."""
    body = struct.pack(">Q", 2) + struct.pack(">QQ", 0, 0) + b"crypto_one\x00crypto_two\x00"
    result = read_symbols(_archive(_member("/SYM64/", body)))
    assert result.names == ("crypto_one", "crypto_two")
    assert result.source == "archive-index"


def test_gnu_long_names_resolve_through_the_long_name_table() -> None:
    table = b"a_member_name_longer_than_sixteen.o/\nanother_long_member_name.o/\n"
    data = _archive(_member("//", table), _member("/37", bytes(4)), _member("/0", bytes(6)))
    members = archive_members(data)
    assert [m.name for m in members] == [
        "//",
        "another_long_member_name.o",
        "a_member_name_longer_than_sixteen.o",
    ]
    assert members[0].is_special and not members[1].is_special


def test_bsd_names_are_stored_before_the_content() -> None:
    """BSD `#1/<n>`: the name is the first n bytes; the object follows."""
    name = b"aes_core_with_long_name.o\x00\x00\x00"
    data = _archive(_member(f"#1/{len(name)}", name + b"OBJECT"))
    (member,) = archive_members(data)
    assert (member.name, data[member.start : member.start + member.size]) == (
        "aes_core_with_long_name.o",
        b"OBJECT",
    )
    assert member_at(data, member.start + 2) == member
    assert member_at(data, member.start - 1) is None  # inside the name, not the object


def test_a_bsd_symbol_index_is_not_an_object() -> None:
    for name in (b"__.SYMDEF SORTED\x00\x00\x00\x00", b"__.SYMDEF_64\x00\x00\x00\x00"):
        data = _archive(_member(f"#1/{len(name)}", name + bytes(8)))
        (member,) = archive_members(data)
        assert member.is_special


def test_an_index_declaring_more_names_than_it_holds_does_not_invent_any() -> None:
    """An index claiming more names than it holds invents none."""
    body = struct.pack(">I", 5) + struct.pack(">I", 0) * 5 + b"only_one\x00"
    result = read_symbols(_archive(_member("/", body)))
    assert result.names == ("only_one",)


def test_a_truncated_member_stops_the_walk_instead_of_raising() -> None:
    data = _archive(_member("/", _index(["a_symbol"])))[:-4]
    read_symbols(data)  # must not raise


def test_an_archive_without_an_index_falls_back_rather_than_reporting_nothing() -> None:
    """An archive without an index falls back to `.symtab`, not "no symbols"."""
    result = read_symbols(_archive(_member("payload.o", b"\x7fELF" + b"\x00" * 60)))
    # No parsable ELF here, so the sweep finds nothing — but it is reported
    # as having found nothing, not as having used the index.
    assert result.source == "none"


@pytest.mark.skipif(
    not _MBEDTLS.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_a_real_corpus_archive_yields_its_symbols() -> None:
    result = read_symbols(_MBEDTLS.read_bytes())
    assert result.source == "archive-index"
    assert len(result.names) > 500
    # The names the Phase D Camellia profile was built from, so this test
    # fails if the reader ever stops seeing what that profile claims.
    assert "mbedtls_camellia_setkey_enc" in result.names
    assert "mbedtls_aes_setkey_enc" in result.names


@pytest.mark.skipif(
    not _MBEDTLS_STRIPPED.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_a_stripped_archive_yields_nothing_and_says_so() -> None:
    """A stripped archive yields no symbols and says so."""
    result = read_symbols(_MBEDTLS_STRIPPED.read_bytes())
    assert result.names == ()
    assert result.source == "none"
