"""Real-binary tests for `pclntab` recovery, across every format version.

The synthetic tests in `test_go_pclntab.py` prove the parser agrees with the
layout we *believe* the runtime uses. These prove it agrees with what the Go
toolchain actually emits, which is a different claim and the one dossier 0002
says matters: a parser that is wrong about the reserved `textStart` slot still
produces convincing output on some real binaries, so agreeing with a fixture we
built ourselves is not evidence.

Fixtures come from `corpus/scripts/fetch_go_fixtures.py` — the Go
distribution's own `go` and `gofmt` binaries, each compiled by the release that
ships it, checksum-verified against `go.dev/dl`. They live under
`corpus/build/` (gitignored), so these tests skip on a clean checkout. Run the
fetcher to make them execute.

`gofmt` is the negative control: a clean parse that legitimately finds zero
crypto packages. `go` is the positive one — it links most of the standard
crypto library for module-checksum verification and proxy TLS.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.go_pclntab import (
    GoCryptoKind,
    build_function_index,
    find_pclntab,
    is_go_binary,
    iter_function_names,
    scan_go_symbols,
)

_GO_CORPUS = Path(__file__).parent.parent.parent.parent / "corpus" / "build" / "go"
_MANIFEST = _GO_CORPUS / "manifest.json"

_MISSING = "corpus/build/go absent — run corpus/scripts/fetch_go_fixtures.py"


def _manifest_entries() -> list[dict[str, object]]:
    if not _MANIFEST.is_file():
        return []
    data = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    entries: list[dict[str, object]] = data["binaries"]
    return entries


_ENTRIES = _manifest_entries()
_IDS = [str(e["path"]) for e in _ENTRIES]


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize("entry", _ENTRIES, ids=_IDS)
def test_every_format_version_decodes_as_the_manifest_says(entry: dict[str, object]) -> None:
    """The version matrix. An empty `expected_pclntab_format` means the format
    is deliberately unsupported (go1.2, i.e. Go <= 1.15) and must be refused
    rather than half-parsed."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    header = find_pclntab(data)

    expected = str(entry["expected_pclntab_format"])
    if not expected:
        assert header is None
        return
    assert header is not None
    assert header.go_version == expected
    assert header.ptr_size == 8
    assert header.little_endian is True


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize("entry", _ENTRIES, ids=_IDS)
def test_every_go_binary_is_recognised_as_go(entry: dict[str, object]) -> None:
    """Including the go1.2-format ones the parser cannot read. "Not a Go
    binary" and "a Go binary we could not read" are different claims, and only
    the second is a coverage gap — if this collapses, a Go 1.15 artifact starts
    reading as "no crypto here", a false negative dressed up as a clean scan."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    assert is_go_binary(data) is True


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_recovered_names_are_plausible_go_symbols(entry: dict[str, object]) -> None:
    """A misparsed header yields a name table that decodes to garbage, so the
    cheapest end-to-end check is that the names look like Go symbols and that
    the runtime ones — present in every Go binary ever linked — are there."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None

    names = iter_function_names(data, header)

    assert len(names) > 1000
    assert any(n.startswith("runtime.") for n in names)
    assert all(n.isprintable() for n in names)


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry",
    [e for e in _ENTRIES if e["binary"] == "go" and e["expected_pclntab_format"]],
    ids=lambda e: str(e["path"]),
)
def test_the_go_tool_yields_its_standard_library_crypto(entry: dict[str, object]) -> None:
    """`go` verifies module checksums and talks TLS to the module proxy, so
    these packages are linked into every version of it. Package attribution has
    to survive the format change, not just header decoding."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    found = {hit.package: hit for hit in scan_go_symbols(data)}

    for package in ("crypto/tls", "crypto/x509", "crypto/ecdsa", "crypto/rsa", "crypto/sha256"):
        assert package in found, f"{package} missing from {entry['path']}"
    assert found["crypto/ecdsa"].kind is GoCryptoKind.ASYMMETRIC
    assert found["crypto/tls"].kind is GoCryptoKind.PROTOCOL
    # The dominant package by function count, in every build checked.
    assert found["crypto/tls"].function_count > 100


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry",
    [e for e in _ENTRIES if e["binary"] == "gofmt" and e["expected_pclntab_format"]],
    ids=lambda e: str(e["path"]),
)
def test_the_negative_control_parses_cleanly_and_finds_no_crypto(
    entry: dict[str, object],
) -> None:
    """`gofmt` imports no crypto. A parser that hallucinates packages out of a
    large name table would show up here and nowhere else."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    header = find_pclntab(data)

    assert header is not None  # it parses...
    assert len(iter_function_names(data, header)) > 1000  # ...and yields plenty of names...
    assert scan_go_symbols(data) == ()  # ...none of which are crypto.


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
def test_the_go12_format_is_read_with_function_level_facts() -> None:
    """Go <= 1.15 uses the go1.2 header (no name-table offset; `_func` offsets
    relative to the table start). Read since W1 P4 — before that this binary
    yielded 8 of the 28 algorithms a manual inventory found in it. The
    function-level table and the optional vendor prefix are what name the
    RSA schemes, SHA-2 truncations, TLS PRF and the vendored x/crypto AEAD."""
    legacy = [e for e in _ENTRIES if e["expected_pclntab_format"] == "go1.2-1.15"]
    assert legacy, "the go1.2-format fixtures are what this test is about"
    go_tool = next(e for e in legacy if e["binary"] == "go")
    data = (_GO_CORPUS / str(go_tool["path"])).read_bytes()

    refs = {hit.registry_ref for hit in scan_go_symbols(data)}

    for expected in ("rsa-oaep", "rsa-pss", "sha-224", "sha-512/256", "tls-prf", "hkdf"):
        assert expected in refs, expected
    assert {"chacha20-poly1305", "poly1305", "3des"} <= refs


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_the_function_index_covers_every_function_in_order(entry: dict[str, object]) -> None:
    """`functab` changed shape at go1.18 (pointer-sized absolute entries became
    uint32 offsets from textStart) and so did `_func`'s `nameOff` position.
    Both are off-by-one-word errors that produce a plausible-looking index, so
    the check is that the count matches the header and the order is ascending
    — not merely that something parsed."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None

    index = build_function_index(data, header)

    assert index is not None
    assert len(index.functions) == header.nfunc
    assert list(index.addresses) == sorted(index.addresses)
    assert index.text_end > index.addresses[-1]
    assert all(f.name for f in index.functions)


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_an_address_inside_a_function_resolves_to_that_function(
    entry: dict[str, object],
) -> None:
    """The whole point of the index: an address in the middle of a function
    must name that function, not its neighbour. Probing entry+4 rather than
    entry itself is deliberate — an off-by-one in the bisect boundary only
    shows up away from the exact entry point."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None
    index = build_function_index(data, header)
    assert index is not None

    for candidate in index.functions[:200]:
        resolved = index.function_at(candidate.address + 4)
        assert resolved is not None
        assert resolved.name == candidate.name


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_addresses_outside_the_text_segment_resolve_to_nothing(
    entry: dict[str, object],
) -> None:
    """A lookup that cannot be answered must say so. Returning the nearest
    function for an address in `.rodata` would put a confident, wrong symbol on
    somebody else's finding."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None
    index = build_function_index(data, header)
    assert index is not None

    assert index.function_at(index.addresses[0] - 1) is None
    assert index.function_at(index.text_end) is None
    assert index.function_at(index.text_end + 0x100000) is None
    assert index.function_at(index.addresses[0]) is not None


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry",
    [e for e in _ENTRIES if e["binary"] == "go" and e["expected_pclntab_format"]],
    ids=lambda e: str(e["path"]),
)
def test_recovered_crypto_hits_carry_a_resolvable_address(entry: dict[str, object]) -> None:
    """End to end: the address on a hit must round-trip back through the index
    to the same function name it was taken from."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None
    index = build_function_index(data, header)
    assert index is not None

    hits = [h for h in scan_go_symbols(data) if h.address is not None]

    assert hits, "every corpus build yields absolute addresses"
    for hit in hits:
        assert hit.address is not None
        resolved = index.function_at(hit.address)
        assert resolved is not None
        assert resolved.name == hit.function


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_the_reserved_text_start_slot_is_populated_in_every_shipped_release(
    entry: dict[str, object],
) -> None:
    """Go's runtime source says textStart is "no longer stored as it requires a
    relocation". Measured across 1.16 through 1.23, that is not yet true of any
    shipped release: 1.18+ all carry a real base, and 1.16/1.17 do not have the
    slot at all but store absolute addresses instead. Either way the index ends
    up absolute. This test is the tripwire for the day that changes — when it
    fails, `addresses_are_absolute` starts returning False and the degraded
    path in `build_function_index` becomes live rather than theoretical."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None

    if header.go_version in ("go1.2-1.15", "go1.16-1.17"):
        assert header.text_start is None  # no slot in these formats; addresses absolute
    else:
        assert header.text_start is not None

    index = build_function_index(data, header)
    assert index is not None
    assert index.addresses_are_absolute is True
