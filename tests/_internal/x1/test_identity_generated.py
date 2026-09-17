"""Phase 1 gate: the generated identity layer is complete, consistent, and
agrees with the other sources it can be checked against.

"Complete" is the hard part and the reason several of these tests look
paranoid. An identity table that silently contains *most* OIDs behaves
exactly like a correct one — nothing errors, output still validates, and the
absence only shows up as findings that never fire. This file exists to make
partial extraction fail loudly:

- the OID table must cover every OID the shipped profiles already use,
- it must cover the post-quantum arc, which is where a stale or
  half-parsed table would hurt most,
- and it must agree with the independently generated curve table, which is
  the one cross-source check available without a second OID registry.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.cbom.cyclonedx_registry_data import (
    ALGORITHM_FAMILIES,
    ELLIPTIC_CURVES,
)
from cbom_binary_scanner._internal.x1.curves_generated import ALL_STANDARD_CURVES
from cbom_binary_scanner._internal.x1.identity_generated import (
    ALGORITHM_FAMILIES_BY_NAME,
    ALGORITHM_FAMILY_DEFS,
    ALL_OIDS,
    OID_BY_DOTTED,
    OID_BY_SHORT_NAME,
    TLS_CIPHER_SUITES,
    TLS_CIPHER_SUITES_BY_NAME,
    TLS_GROUPS_BY_NAME,
    TLS_SUPPORTED_GROUPS,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

# OpenSSL's own table disagrees with X9.62 on one curve name: the standard
# calls OID 1.2.840.10045.3.0.4 `c2pnb176w1` (and std-curves follows the
# standard), while OpenSSL's objects.txt records `c2pnb176v1`. Recorded here
# with the resolution rather than silently tolerated, so the cross-source
# check below stays strict for every other curve.
_KNOWN_SOURCE_DISAGREEMENTS = {
    "1.2.840.10045.3.0.4": "X9.62 names it c2pnb176w1; OpenSSL's table says c2pnb176v1",
}


def test_the_oid_table_is_substantially_complete() -> None:
    """A tripwire with a real number behind it: parsing `objects.txt` without
    handling `!Alias` arcs, `!module` scopes or `-`/`_` name equivalence
    yields 919 OIDs and looks perfectly healthy. Correct parsing yields
    ~1,350. A floor well above the broken value is what makes the difference
    visible."""
    assert len(ALL_OIDS) > 1200
    assert len(OID_BY_DOTTED) > 1200


@pytest.mark.parametrize(
    ("oid", "expected_substring"),
    [
        ("1.2.840.113549.1.1.1", "rsaEncryption"),
        ("1.2.840.113549.1.1.10", "RSASSA-PSS"),
        ("1.2.840.10045.3.1.7", "prime256v1"),
        ("1.3.132.0.10", "secp256k1"),
        ("1.3.101.112", "ED25519"),
        ("2.16.840.1.101.3.4.1.46", "aes"),
        ("2.16.840.1.101.3.4.2.1", "SHA256"),
        ("1.2.840.10045.4.3.2", "ecdsa"),
    ],
)
def test_well_known_oids_resolve_to_recognisable_names(oid: str, expected_substring: str) -> None:
    entry = OID_BY_DOTTED[oid]
    names = " ".join(n for n in (entry.short_name, entry.long_name) if n)

    assert expected_substring.lower() in names.lower()


@pytest.mark.parametrize(
    "oid",
    [
        "2.16.840.1.101.3.4.3.17",  # ML-DSA-44
        "2.16.840.1.101.3.4.3.18",  # ML-DSA-65
        "2.16.840.1.101.3.4.3.19",  # ML-DSA-87
        "2.16.840.1.101.3.4.3.20",  # SLH-DSA-SHA2-128s
        "2.16.840.1.101.3.4.4.1",  # ML-KEM-512
        "2.16.840.1.101.3.4.4.2",  # ML-KEM-768
        "2.16.840.1.101.3.4.4.3",  # ML-KEM-1024
    ],
)
def test_the_post_quantum_arc_is_present(oid: str) -> None:
    """These come from OpenSSL's table, which already carries the NIST CSOR
    registrations — so the PQC OIDs need no hand transcription from CSOR web
    pages. Pinned because they sit under `nistAlgorithms`, an arc defined via
    `!Alias`: the exact construct whose mishandling drops them silently."""
    assert oid in OID_BY_DOTTED


def test_every_oid_used_by_a_shipped_profile_is_in_the_table() -> None:
    """The compatibility gate for Phase 4's wiring: the generated table must
    be a superset of what the hand-authored profiles already rely on, or
    swapping the OID scanner over to it would lose detections."""
    profile_oids = {oid for profile in ALL_PROFILES for oid in profile.oids}
    missing = sorted(oid for oid in profile_oids if oid not in OID_BY_DOTTED)

    assert missing == []
    # Anti-vacuity floor: 24 *distinct* OIDs across the shipped profiles (25
    # declarations, one shared by two profiles). Well below that number means
    # the profiles were gutted, not that the table improved.
    assert len(profile_oids) >= 20


def test_curve_oids_agree_with_the_independently_generated_curve_table() -> None:
    """Cross-source corroboration: the curve table comes from std-curves and
    the OID table from OpenSSL, with no shared derivation. Where both name
    the same OID, at least one name must match.

    This check earned its place — it is what exposed a dedup bug in the curve
    generator, where a leading zero in a hex order (`0x1000...` vs
    `0x01000...`) split thirteen curves into duplicate entries.
    """
    disagreements = []
    for curve in ALL_STANDARD_CURVES:
        for oid in curve.oids:
            entry = OID_BY_DOTTED.get(oid)
            if entry is None or oid in _KNOWN_SOURCE_DISAGREEMENTS:
                continue
            names = {n for n in (entry.short_name, entry.long_name) if n}
            if not names & set(curve.aliases):
                disagreements.append((oid, curve.name, sorted(names)))

    assert disagreements == []


def test_most_curve_oids_are_corroborated_by_the_openssl_table() -> None:
    """Guards the vacuous-pass case for the test above: if curve OIDs stopped
    resolving entirely, "no disagreements" would be true and meaningless."""
    curve_oids = [oid for curve in ALL_STANDARD_CURVES for oid in curve.oids]
    resolved = [oid for oid in curve_oids if oid in OID_BY_DOTTED]

    assert len(resolved) >= int(0.9 * len(curve_oids))


def test_algorithm_families_carry_standards_and_variants() -> None:
    assert len(ALGORITHM_FAMILY_DEFS) > 90
    aes = ALGORITHM_FAMILIES_BY_NAME["AES"]

    assert any(name.startswith("FIPS197") for name, _ in aes.standards)
    assert all(url.startswith("https://") for _, url in aes.standards)
    assert "block-cipher" in aes.primitives
    assert any("GCM" in variant.pattern for variant in aes.variants)


def test_the_family_definitions_cover_the_enum_the_emitter_validates_against() -> None:
    """`cyclonedx_registry_data.py` gates what may be written into a 1.7
    document. The definitions file is the same registry's richer half, so
    every enum name should have a definition — a name the emitter may write
    but the knowledge base cannot explain would be a gap."""
    defined = set(ALGORITHM_FAMILIES_BY_NAME)
    undefined = sorted(ALGORITHM_FAMILIES - defined)

    assert undefined == []


def test_the_vendored_enums_still_match_the_snapshot_they_were_taken_from() -> None:
    """The previously hand-vendored enums were checked against the fresh
    snapshot when this layer was generated: 93 families and 246 curves, with
    no additions or removals. Pinned so a future re-vendor that changes them
    shows up as a failing test rather than a silent behaviour change in what
    the emitter is allowed to write."""
    assert len(ALGORITHM_FAMILIES) == 93
    assert len(ELLIPTIC_CURVES) == 246


def test_tls_code_points_are_named_registrations_only() -> None:
    assert len(TLS_CIPHER_SUITES) > 300
    assert len(TLS_SUPPORTED_GROUPS) > 40
    names = [point.name for point in (*TLS_CIPHER_SUITES, *TLS_SUPPORTED_GROUPS)]

    assert not [n for n in names if n.lower().startswith(("unassigned", "reserved"))]


def test_modern_tls_suites_and_groups_resolve_with_ianas_own_recommendation() -> None:
    """`recommended` is IANA's column, recorded rather than judged — which is
    what lets M4/M6 report "negotiated a suite IANA does not recommend"
    without this project inventing its own opinion."""
    suite = TLS_CIPHER_SUITES_BY_NAME["TLS_AES_128_GCM_SHA256"]
    legacy = TLS_CIPHER_SUITES_BY_NAME["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]

    assert suite.value == "0x13,0x01"
    assert suite.recommended is True
    assert legacy.recommended is False
    assert "x25519" in TLS_GROUPS_BY_NAME


def test_short_name_lookup_is_populated_and_consistent() -> None:
    entry = OID_BY_SHORT_NAME["prime256v1"]

    assert entry.oid == "1.2.840.10045.3.1.7"
    assert len(OID_BY_SHORT_NAME) > 1000
