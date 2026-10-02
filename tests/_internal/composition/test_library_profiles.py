"""Every ``version_patterns`` entry matches its own real cited banner byte
string, and does not match a neighboring-but-wrong one — the profile-level
regex correctness this table's own docstring promises (see
library_profiles.py's module docstring for the real-ground-truth
corrections made to the BoringSSL discriminator during this phase)."""

from __future__ import annotations

from cbom_binary_scanner._internal.composition.library_profiles import (
    ALL_LIBRARY_PROFILES,
    BORINGSSL_PROFILE,
    BOTAN_PROFILE,
    BOUNCYCASTLE_PROFILE,
    GNUTLS_PROFILE,
    LIBSODIUM_PROFILE,
    LIBTOMCRYPT_PROFILE,
    MBEDTLS_PROFILE,
    NSS_PROFILE,
    OPENSSL_PROFILE,
    WOLFSSL_PROFILE,
)


def test_all_library_profiles_contains_every_named_profile() -> None:
    assert len(ALL_LIBRARY_PROFILES) == 15
    names = {p.name for p in ALL_LIBRARY_PROFILES}
    assert names == {
        "OpenSSL",
        "BoringSSL",
        "LibreSSL",
        "AWS-LC",
        "wolfSSL",
        "libsodium",
        "mbedTLS",
        "Botan",
        "LibTomCrypt",
        "GnuTLS",
        "NSS",
        "libgcrypt",
        "Crypto++",
        "Nettle",
        "BouncyCastle",
    }


def test_boringssl_is_ordered_before_openssl_for_the_discriminator_short_circuit() -> None:
    names = [p.name for p in ALL_LIBRARY_PROFILES]
    assert names.index("BoringSSL") < names.index("OpenSSL")


def test_openssl_pre_3_0_pattern_matches_real_style_banner() -> None:
    banner = b"OpenSSL 1.1.1w  25 Jan 2024"
    assert OPENSSL_PROFILE.version_patterns[0].search(banner) is not None


def test_openssl_pre_3_0_pattern_does_not_match_a_3_x_banner() -> None:
    banner = b"OpenSSL 3.3.2 3 Sep 2024"
    assert OPENSSL_PROFILE.version_patterns[0].search(banner) is None


def test_openssl_3_x_pattern_matches_the_real_confirmed_banner() -> None:
    # Confirmed against the real corpus/build/openssl/gcc-O0/libcrypto.a fixture.
    banner = b"OpenSSL 3.3.2 3 Sep 2024"
    assert OPENSSL_PROFILE.version_patterns[1].search(banner) is not None


def test_openssl_3_x_pattern_does_not_match_a_1_x_banner() -> None:
    banner = b"OpenSSL 1.1.1w  25 Jan 2024"
    assert OPENSSL_PROFILE.version_patterns[1].search(banner) is None


def test_boringssl_name_literal_matches_the_real_confirmed_string() -> None:
    # Confirmed against the real corpus/build/boringssl/gcc-O0/libcrypto.a
    # fixture's own version-info string table.
    real_context = b"BoringSSL\x00compiler: n/a\x00built on: n/a\x00platform: n/a\x00"
    assert BORINGSSL_PROFILE.version_patterns[0].search(real_context) is not None


def test_boringssl_compound_literal_pattern_is_well_formed_even_if_unconfirmed() -> None:
    # Not found in this project's own real corpus fixture (see
    # library_profiles.py's module docstring) — kept as a secondary
    # candidate pattern, still expected to match its own cited literal text.
    banner = b"OpenSSL 1.1.1 (compatible; BoringSSL)"
    assert BORINGSSL_PROFILE.version_patterns[1].search(banner) is not None


def test_boringssl_discriminator_is_the_real_confirmed_literal_not_the_macro() -> None:
    # OPENSSL_IS_BORINGSSL is a preprocessor macro (include/openssl/is_boringssl.h)
    # -- it never appears as a linker symbol or string in a compiled binary.
    assert BORINGSSL_PROFILE.discriminator_symbol == "BoringSSL"


def test_wolfssl_bare_pattern_matches_a_real_style_semver() -> None:
    assert WOLFSSL_PROFILE.version_patterns[0].search(b"\x005.7.4\x00") is not None
    assert WOLFSSL_PROFILE.bare_version is True


def test_libsodium_bare_pattern_matches_a_real_style_semver() -> None:
    assert LIBSODIUM_PROFILE.version_patterns[0].search(b"\x001.0.20\x00") is not None
    assert LIBSODIUM_PROFILE.bare_version is True


def test_mbedtls_pattern_matches_real_confirmed_banner() -> None:
    # Confirmed against corpus/build/mbedtls/gcc-O0/libmbedcrypto.a.
    assert MBEDTLS_PROFILE.version_patterns[0].search(b"Mbed TLS 3.6.2") is not None


def test_mbedtls_pattern_does_not_match_a_differently_named_banner() -> None:
    assert MBEDTLS_PROFILE.version_patterns[0].search(b"Botan 3.6.2") is None


def test_botan_pattern_matches_its_cited_literal_shape() -> None:
    assert BOTAN_PROFILE.version_patterns[0].search(b"Botan 3.6.1") is not None


def test_botan_pattern_does_not_match_libtomcrypt_shaped_banner() -> None:
    assert BOTAN_PROFILE.version_patterns[0].search(b"LibTomCrypt 1.18.2") is None


def test_libtomcrypt_pattern_matches_its_cited_literal_shape() -> None:
    assert LIBTOMCRYPT_PROFILE.version_patterns[0].search(b"LibTomCrypt 1.18.2") is not None


def test_libtomcrypt_pattern_does_not_match_botan_shaped_banner() -> None:
    assert LIBTOMCRYPT_PROFILE.version_patterns[0].search(b"Botan 3.6.1") is None


def test_gnutls_bare_pattern_matches_a_real_style_semver() -> None:
    assert GNUTLS_PROFILE.version_patterns[0].search(b"\x003.8.9\x00") is not None
    assert GNUTLS_PROFILE.bare_version is True


def test_nss_bare_pattern_matches_a_real_style_semver() -> None:
    assert NSS_PROFILE.version_patterns[0].search(b"\x003.125\x00") is not None
    assert NSS_PROFILE.bare_version is True


def test_bouncycastle_profile_has_no_byte_regex_patterns() -> None:
    # Resolved via jvm_manifest.find_bouncycastle_version instead — see
    # that module and test_jvm_manifest.py.
    assert BOUNCYCASTLE_PROFILE.version_patterns == ()
    assert BOUNCYCASTLE_PROFILE.ecosystem == "maven"


def test_every_profile_cites_at_least_one_source() -> None:
    for profile in ALL_LIBRARY_PROFILES:
        assert profile.sources, f"{profile.name} has no cited source"


def test_capability_cutovers_left_empty_are_documented_as_deliberate() -> None:
    # These five profiles have no confirmed, citable single-version PQC
    # cutover (see each profile's own capability_cutovers comment) --
    # correctly left empty, not guessed.
    no_pqc_profiles = (
        MBEDTLS_PROFILE,
        BOTAN_PROFILE,
        LIBTOMCRYPT_PROFILE,
        GNUTLS_PROFILE,
        NSS_PROFILE,
    )
    for profile in no_pqc_profiles:
        assert profile.capability_cutovers == ()


def test_openssl_and_wolfssl_have_real_cited_pqc_cutovers() -> None:
    assert any(c.version_floor == (3, 5, 0) for c in OPENSSL_PROFILE.capability_cutovers)
    assert any(c.version_floor == (5, 7, 4) for c in WOLFSSL_PROFILE.capability_cutovers)
    assert any(c.version_floor == (5, 8, 0) for c in WOLFSSL_PROFILE.capability_cutovers)
