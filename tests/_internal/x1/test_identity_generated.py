"""Generated identity layer tests (Phase 1): complete, consistent, cross-checked.

A partial table fails silently, so these check that the OID table:
- covers every OID the profiles use;
- covers the post-quantum arc;
- agrees with the separately generated curve table.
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
    """The OID table has ~1,350 entries (bad `!Alias`/`!module` handling gives 919)."""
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
    """The PQC OIDs under `nistAlgorithms` (an `!Alias` arc) are present."""
    assert oid in OID_BY_DOTTED


def test_every_oid_used_by_a_shipped_profile_is_in_the_table() -> None:
    """Every profile OID is in the table."""
    profile_oids = {oid for profile in ALL_PROFILES for oid in profile.oids}
    missing = sorted(oid for oid in profile_oids if oid not in OID_BY_DOTTED)

    assert missing == []
    # Anti-vacuity floor: 24 *distinct* OIDs across the shipped profiles (25
    # declarations, one shared by two profiles). Well below that number means
    # the profiles were gutted, not that the table improved.
    assert len(profile_oids) >= 20


def test_curve_oids_agree_with_the_independently_generated_curve_table() -> None:
    """Curve OIDs agree between OpenSSL's table and std-curves (at least one name matches).

    This caught a curve dedup bug (leading zero in a hex order split 13 curves).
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
    """Most curve OIDs are in OpenSSL's table, so the test above is not vacuous."""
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
    """Every family enum name the 1.7 emitter accepts has a definition."""
    defined = set(ALGORITHM_FAMILIES_BY_NAME)
    undefined = sorted(ALGORITHM_FAMILIES - defined)

    assert undefined == []


def test_the_vendored_enums_still_match_the_snapshot_they_were_taken_from() -> None:
    """The vendored enums match the snapshot: 93 families, 246 curves."""
    assert len(ALGORITHM_FAMILIES) == 93
    assert len(ELLIPTIC_CURVES) == 246


def test_tls_code_points_are_named_registrations_only() -> None:
    assert len(TLS_CIPHER_SUITES) > 300
    assert len(TLS_SUPPORTED_GROUPS) > 40
    names = [point.name for point in (*TLS_CIPHER_SUITES, *TLS_SUPPORTED_GROUPS)]

    assert not [n for n in names if n.lower().startswith(("unassigned", "reserved"))]


def test_modern_tls_suites_and_groups_resolve_with_ianas_own_recommendation() -> None:
    """Modern TLS suites and groups carry IANA's `recommended` value."""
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
