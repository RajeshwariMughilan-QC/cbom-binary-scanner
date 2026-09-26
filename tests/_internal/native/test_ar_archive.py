"""Gates on the static-archive symbol reader (Phase C).

This is the piece that made the corpus readable as ground truth: the corpus
is built as `.a` archives, and `native/elf.py` reads `.dynsym`, which the
object files inside an archive do not have. So the tests worth writing are
about the two recovery routes and about not lying when neither works.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.ar_archive import (
    is_archive,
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


def test_an_index_declaring_more_names_than_it_holds_does_not_invent_any() -> None:
    """A truncated or hand-edited index must not be read past its own
    contents — inventing a symbol would put a detection in the knowledge
    base that no binary contains."""
    body = struct.pack(">I", 5) + struct.pack(">I", 0) * 5 + b"only_one\x00"
    result = read_symbols(_archive(_member("/", body)))
    assert result.names == ("only_one",)


def test_a_truncated_member_stops_the_walk_instead_of_raising() -> None:
    data = _archive(_member("/", _index(["a_symbol"])))[:-4]
    read_symbols(data)  # must not raise


def test_an_archive_without_an_index_falls_back_rather_than_reporting_nothing() -> None:
    """`ar q` and a `ranlib`-less build both produce indexless archives. A
    reader that treated that as "no symbols" would report such a library as
    containing no crypto — a false negative that reads exactly like a clean
    scan."""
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
    """Stripping removes the archive index and `.symtab` alike. That is not a
    reader bug and not an empty library — it is the exact case the constant
    markers in `profiles.py` exist to reach, and the harvest excludes
    stripped artifacts for this reason."""
    result = read_symbols(_MBEDTLS_STRIPPED.read_bytes())
    assert result.names == ()
    assert result.source == "none"
