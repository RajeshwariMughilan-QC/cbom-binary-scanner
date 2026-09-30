"""``capabilities_for`` against real version pairs on each side of a real,
hand-citable cutover (OpenSSL 3.5.0, wolfSSL 5.7.4/5.8.0), plus the honest
"unresolved" outcomes for an unparseable/unknown version and for
``version=None``."""

from __future__ import annotations

from cbom_binary_scanner._internal.composition.capabilities import (
    capabilities_for,
    get_host_capabilities_manifest,
)


def test_openssl_below_cutover_has_no_pqc_algorithms() -> None:
    caps = capabilities_for("OpenSSL", "3.3.2")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset()


def test_openssl_at_cutover_has_the_real_cited_pqc_algorithms() -> None:
    caps = capabilities_for("OpenSSL", "3.5.0")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset({"ML-KEM", "ML-DSA", "SLH-DSA"})


def test_openssl_above_cutover_still_has_the_pqc_algorithms() -> None:
    caps = capabilities_for("OpenSSL", "3.6.1")
    assert caps.resolved is True
    assert {"ML-KEM", "ML-DSA", "SLH-DSA"} <= caps.algorithms_present


def test_wolfssl_below_5_7_4_has_no_pqc_algorithms() -> None:
    caps = capabilities_for("wolfSSL", "5.7.3")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset()


def test_wolfssl_at_5_7_4_has_ml_kem_only() -> None:
    caps = capabilities_for("wolfSSL", "5.7.4")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset({"ML-KEM"})


def test_wolfssl_at_5_8_0_unions_both_cutovers() -> None:
    # 5.8.0 meets both the 5.7.4 and 5.8.0 floors -- both cutovers'
    # algorithms_added should be unioned, not just the latest one's.
    caps = capabilities_for("wolfSSL", "5.8.0")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset({"ML-KEM", "Hybrid-PQC-TLS"})


def test_mbedtls_never_resolves_pqc_algorithms_but_is_still_resolved() -> None:
    # A real, meaningful negative result: we know the version, and know it
    # has none of the modeled PQC algorithms -- distinct from "unresolved".
    caps = capabilities_for("mbedTLS", "3.6.2")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset()


def test_none_version_is_always_unresolved_never_assumed() -> None:
    caps = capabilities_for("OpenSSL", None)
    assert caps.resolved is False
    assert caps.algorithms_present == frozenset()


def test_unparseable_version_is_unresolved() -> None:
    caps = capabilities_for("OpenSSL", "not-a-version")
    assert caps.resolved is False


def test_unknown_library_name_is_unresolved() -> None:
    caps = capabilities_for("NotARealLibrary", "1.2.3")
    assert caps.resolved is False


def test_two_component_nss_version_still_resolves_a_tuple() -> None:
    # NSS's own real version macro is two-component ("3.125") -- confirmed
    # this still parses (patch defaults to 0), even though NSS has no
    # capability_cutovers entries to look up.
    caps = capabilities_for("NSS", "3.125")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset()


def test_version_with_trailing_qualifier_still_resolves() -> None:
    caps = capabilities_for("OpenSSL", "3.5.0-beta1")
    assert caps.resolved is True
    assert caps.algorithms_present == frozenset({"ML-KEM", "ML-DSA", "SLH-DSA"})


def test_get_host_capabilities_manifest_returns_engines() -> None:
    manifest = get_host_capabilities_manifest()
    as_dict = manifest.to_dict()

    assert "engines" in as_dict
    assert isinstance(as_dict["engines"], list)
    assert len(as_dict["engines"]) > 0
    engine_names = {engine["name"] for engine in as_dict["engines"]}
    assert "defusedxml" in engine_names
    assert "lief" in engine_names
    assert "androguard" in engine_names
