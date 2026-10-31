"""`pclntab` tests on real Go binaries, across every format version.

Fixtures: the `go` and `gofmt` binaries from each Go release
(`corpus/scripts/fetch_go_fixtures.py`, checksum-verified against go.dev/dl).
They live in gitignored `corpus/build/`, so tests skip on a clean checkout.

`gofmt` is the negative control (no crypto); `go` links most of the crypto library.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.go_pclntab import (
    _NAMES_NO_ALGORITHM,
    _PACKAGES,
    GoCryptoKind,
    build_function_index,
    find_pclntab,
    import_path_form,
    is_go_binary,
    iter_function_names,
    scan_go_symbols,
    text_start_of,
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
    """Each format decodes as the manifest says; an empty format (go1.2) must be refused."""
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
    """Every Go binary, including unreadable go1.2 ones, is recognised as Go."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    assert is_go_binary(data) is True


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_recovered_names_are_plausible_go_symbols(entry: dict[str, object]) -> None:
    """Recovered names look like Go symbols, including runtime functions."""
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
    """The `go` tool yields its standard-library crypto packages in every format."""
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
    """`gofmt` parses cleanly and has no crypto."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    header = find_pclntab(data)

    assert header is not None  # it parses...
    assert len(iter_function_names(data, header)) > 1000  # ...and yields plenty of names...
    assert scan_go_symbols(data) == ()  # ...none of which are crypto.


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
def test_the_go12_format_is_read_with_function_level_facts() -> None:
    """The go1.2 format (Go <= 1.15) is read, with function-level facts.

    Before W1 P4 this binary gave 8 of 28 algorithms found manually."""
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
    """The function index has the header's count, in ascending order."""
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
    """An address inside a function (entry+4) resolves to that function."""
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
    """Addresses outside the text segment resolve to nothing."""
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
    """A hit's address resolves back to its own function name."""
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
def test_the_reserved_text_start_slot_is_written_until_go1_26(
    entry: dict[str, object],
) -> None:
    """The `textStart` slot is written in 1.18-1.25 and empty from 1.26.

    1.16/1.17 have no slot. Hence `text_start_of` reads the base from the container."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None

    if header.go_version in ("go1.2-1.15", "go1.16-1.17"):
        assert header.text_start is None  # no slot in these formats; addresses absolute
    elif _minor(entry) >= 26:
        assert header.text_start is None
    else:
        assert header.text_start is not None


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_the_container_text_start_is_the_base_in_every_release(
    entry: dict[str, object],
) -> None:
    """The container's `.text` address is the base in every release."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None

    base = text_start_of(data, header)
    if header.text_start is not None:
        assert base == header.text_start
    index = build_function_index(data, header)
    assert index is not None
    assert index.addresses_are_absolute is True


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if e["expected_pclntab_format"]], ids=lambda e: str(e["path"])
)
def test_every_crypto_package_is_either_mapped_or_named_as_naming_nothing(
    entry: dict[str, object],
) -> None:
    """Every crypto package is either mapped or listed as naming nothing.

    Catches moves like go1.24's `crypto/internal/fips140/*` and go1.26's
    `crypto/hpke`, which silently dropped HKDF, SHAKE and HPKE before."""
    known = sorted(set(_PACKAGES) | _NAMES_NO_ALGORITHM, key=len, reverse=True)
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    header = find_pclntab(data)
    assert header is not None
    names = iter_function_names(data, header)
    unaccounted = set()
    for raw in names:
        name = import_path_form(raw)
        if not name.startswith(("crypto/", "crypto.", "golang.org/x/crypto/")):
            continue
        if not any(name.startswith(package + ".") for package in known):
            unaccounted.add(raw)
    assert sorted(unaccounted)[:5] == []


def _minor(entry: dict[str, object]) -> int:
    return int(str(entry["go_version"]).removeprefix("go").split(".")[1])
