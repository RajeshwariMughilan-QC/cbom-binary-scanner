"""The specification-derived scanner markers: what is shipped, and why it is safe.

The tables themselves are proven by known-answer tests (`test_spec_tables.py`).
This module covers the second gate of the Tier 3 rule: a shape is shipped only
if a real build contains it, and the whole set is free of the collisions that
would turn one algorithm's constants into another's false positive.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yara

from cbom_binary_scanner._internal.native.constants import scan_constants
from cbom_binary_scanner._internal.x1 import spec_derivations as sd
from cbom_binary_scanner._internal.x1 import spec_tables_generated as t
from cbom_binary_scanner._internal.x1.capa_constants_generated import (
    ENCRYPT_DATA_USING_CAMELLIA_CALCCRYPTO_SBOX,
)
from cbom_binary_scanner._internal.x1.cipher_tables_generated import ARIA_SB2
from cbom_binary_scanner._internal.x1.derivations import compute_aes_sbox
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.spec_markers import markers_for, spec_registry_refs

_CORPUS = Path(__file__).resolve().parents[3] / "corpus" / "build"


def _inverse_aes_sbox() -> bytes:
    return sd.invert_permutation(compute_aes_sbox())


def test_every_spec_ref_has_a_profile_carrying_its_markers() -> None:
    by_ref = {p.registry_ref: p for p in ALL_PROFILES}
    for ref in spec_registry_refs():
        profile = by_ref[ref]
        names = {m.name for m in profile.fixed_byte_markers}
        assert {m.name for m in markers_for(ref)} <= names, ref


def test_no_two_registry_refs_share_marker_bytes() -> None:
    """A shared constant belongs to a primitive-level profile, never to two."""
    owners: dict[bytes, set[str]] = {}
    for profile in ALL_PROFILES:
        for marker in profile.fixed_byte_markers:
            owners.setdefault(marker.value, set()).add(profile.registry_ref)
    shared = {value: refs for value, refs in owners.items() if len(refs) > 1}
    assert not shared, sorted(sorted(r) for r in shared.values())


def test_aes_shaped_tables_are_not_markers() -> None:
    values = {data for _ref, _name, data in t.SPEC_MARKERS}
    assert compute_aes_sbox() not in values
    assert _inverse_aes_sbox() not in values
    assert compute_aes_sbox() == t.ARIA_SB1
    assert _inverse_aes_sbox() == t.ARIA_SB3


def test_independent_sources_agree_with_the_rfc_derived_tables() -> None:
    """capa's Camellia S-box and the ARIA S2 lifted from a corpus build were
    obtained without the RFC text; they must equal what the RFC parse gives."""
    assert ENCRYPT_DATA_USING_CAMELLIA_CALCCRYPTO_SBOX == t.CAMELLIA_SBOX1
    assert ARIA_SB2 == t.ARIA_SB2


def test_big_endian_markers_are_the_byte_swaps_of_their_little_endian_twins() -> None:
    markers = {(ref, name): data for ref, name, data in t.SPEC_MARKERS}
    pairs = 0
    for (ref, name), data in markers.items():
        if not name.endswith("_le"):
            continue
        twin = markers[(ref, name[:-3] + "_be")]
        width = 8 if "64" in name or ref in ("streebog", "whirlpool") else 4
        if (ref, name) == ("streebog", "c_le"):
            width = 64  # each 512-bit iteration constant is reversed as a whole
        swapped = b"".join(data[i : i + width][::-1] for i in range(0, len(data), width))
        assert twin == swapped, (ref, name)
        pairs += 1
    assert pairs >= 25


@pytest.mark.parametrize("ref", spec_registry_refs())
def test_each_marker_is_found_by_the_scanner_with_its_own_name(ref: str) -> None:
    for marker in markers_for(ref):
        blob = bytes(range(7)) * 9 + marker.value + bytes(range(3, 19)) * 5
        hits = {(h.registry_ref, h.marker_name) for h in scan_constants(blob)}
        assert (ref, marker.name) in hits, (ref, marker.name)


def test_scanner_reports_blake2_by_its_schedule_not_as_sha2() -> None:
    blob = b"\0" * 32 + t.BLAKE2_SIGMA + b"\0" * 32
    refs = {h.registry_ref for h in scan_constants(blob)}
    assert refs == {"blake2"}


@pytest.mark.skipif(not _CORPUS.is_dir(), reason="Phase 0 corpus not built locally")
def test_every_shipped_little_endian_or_byte_marker_is_observed_in_a_corpus_build() -> None:
    """The Tier 3 second gate. `_be` shapes are the byte-swap of an observed
    `_le` shape (the corpus is little-endian) and are covered above."""
    wanted = {(ref, name): data for ref, name, data in t.SPEC_MARKERS if not name.endswith("_be")}
    rules = yara.compile(
        source="\n".join(
            f"rule m{i} {{ strings: $a = {{ {data.hex()} }} condition: $a }}"
            for i, data in enumerate(wanted.values())
        )
    )
    keys = list(wanted)
    seen: set[tuple[str, str]] = set()
    artifacts = [
        p
        for p in _CORPUS.rglob("*")
        if (p.is_file() and p.suffix in (".a", ".so")) or ".so." in p.name
    ]
    assert artifacts, "corpus present but empty"
    for path in artifacts:
        if path.name.endswith((".symbols", ".json")):
            continue
        for match in rules.match(filepath=str(path)):
            seen.add(keys[int(match.rule[1:])])
        if seen == set(keys):
            break
    assert not (set(keys) - seen), sorted(set(keys) - seen)


def test_blake2_iv_is_not_reported_as_sha2_unless_sha2_round_constants_are_present() -> None:
    from cbom_binary_scanner._internal.x1.derivations import (
        compute_sha256_initial_hash,
        compute_sha256_round_constants,
        compute_sha512_initial_hash,
        compute_sha512_round_constants,
    )

    pad = b"\0" * 16
    blob = pad.join((t.BLAKE2_SIGMA, compute_sha512_initial_hash(), compute_sha256_initial_hash()))
    assert {h.registry_ref for h in scan_constants(blob)} == {"blake2"}
    # A real SHA-2 implementation also carries K: then both are reported.
    with_k = blob + pad + compute_sha512_round_constants() + pad + compute_sha256_round_constants()
    refs = {h.registry_ref for h in scan_constants(with_k)}
    assert {"blake2", "sha-512", "sha-256"} <= refs
    # Without BLAKE2's schedule nothing is suppressed.
    plain = compute_sha512_initial_hash()
    assert {h.registry_ref for h in scan_constants(plain)} == {"sha-512"}
