"""Tests for `find_library_fingerprints` on real binaries.

- Corpus builds: OpenSSL, wolfSSL, libsodium, mbedTLS, BoringSSL
  (`corpus/build/manifest.json`).
- Debian/Ubuntu `.deb`s: Botan, LibTomCrypt, GnuTLS, NSS (fetched and
  verified by `corpus/scripts/fetch_deb_fixtures.py`).
Hand-built bytes are used only where no real build exists (the other side of
a PQC cutover) and for the bare-version discard rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.composition.scanner import find_library_fingerprints
from cbom_binary_scanner._internal.evidence import Confidence

_CORPUS = Path(__file__).parents[3] / "corpus" / "build"
_NATIVE_FIXTURES = Path(__file__).parents[2] / "fixtures" / "native"

_OPENSSL_A = _CORPUS / "openssl" / "gcc-O0" / "libcrypto.a"
_OPENSSL_STRIPPED_A = _CORPUS / "openssl" / "gcc-O0" / "libcrypto.stripped.a"
_WOLFSSL_A = _CORPUS / "wolfssl" / "gcc-O0" / "libwolfssl.a"
_LIBSODIUM_A = _CORPUS / "libsodium" / "gcc-O0" / "libsodium.a"
_MBEDTLS_A = _CORPUS / "mbedtls" / "gcc-O0" / "libmbedcrypto.a"
_BORINGSSL_A = _CORPUS / "boringssl" / "gcc-O0" / "libcrypto.a"

_BOTAN_SO = _CORPUS / "botan" / "system-package" / "libbotan-2.so.19.19.5"
_LIBTOMCRYPT_SO = _CORPUS / "libtomcrypt" / "system-package" / "libtomcrypt.so.1.0.1"
_GNUTLS_SO = _CORPUS / "gnutls" / "system-package" / "libgnutls.so.30.42.0"
_NSS_SO = _CORPUS / "nss" / "system-package" / "libnss3.so"

_corpus_required = pytest.mark.skipif(
    not _OPENSSL_A.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus` first",
)
_deb_fixtures_required = pytest.mark.skipif(
    not _BOTAN_SO.exists(),
    reason=(
        "system-package fixtures not fetched locally — run "
        "`python corpus/scripts/fetch_deb_fixtures.py` first"
    ),
)


@_corpus_required
def test_real_openssl_stripped_fixture_yields_high_confidence_version() -> None:
    """Stripped OpenSSL: the banner is inside the 4 MiB window, so the version is HIGH confidence.

    The unstripped build's banner is at offset 5,045,742, past the window."""
    data = _OPENSSL_STRIPPED_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    openssl = next(fp for fp in fingerprints if fp.name == "OpenSSL")
    assert openssl.version == "3.3.2"
    assert openssl.confidence is Confidence.HIGH
    assert openssl.source == "version_string"


@_corpus_required
def test_real_openssl_unstripped_fixture_falls_back_to_symbol_only_beyond_the_window() -> None:
    """Unstripped OpenSSL: banner past the window, so only a LOW symbol-only fingerprint."""
    data = _OPENSSL_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    openssl = next(fp for fp in fingerprints if fp.name == "OpenSSL")
    assert openssl.version is None
    assert openssl.confidence is Confidence.LOW
    assert openssl.source == "symbol_marker"


def test_openssl_3_5_0_banner_gives_high_confidence_pqc_cutover_side() -> None:
    """The OpenSSL 3.5.0 banner ("OpenSSL 3.5.0 8 Apr 2025") gives the PQC side of the cutover.

    No real 3.5.0 build exists here, so this tests the regex on the real literal."""
    data = b"garbage-prefix\x00OpenSSL 3.5.0 8 Apr 2025\x00garbage-suffix"
    fingerprints = find_library_fingerprints(data)
    openssl = next(fp for fp in fingerprints if fp.name == "OpenSSL")
    assert openssl.version == "3.5.0"
    assert openssl.confidence is Confidence.HIGH


@_corpus_required
def test_real_wolfssl_fixture_yields_high_confidence_version_not_the_toolchain_stamp() -> None:
    """wolfSSL reports 5.7.4, not "11.4.0" from the GCC `.comment` stamp."""
    data = _WOLFSSL_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    wolfssl = next(fp for fp in fingerprints if fp.name == "wolfSSL")
    assert wolfssl.version == "5.7.4"
    assert wolfssl.confidence is Confidence.HIGH
    assert wolfssl.source == "version_string"


def test_wolfssl_5_7_3_bare_version_with_symbol_gives_high_confidence_below_cutover_side() -> None:
    """wolfSSL 5.7.3 (below cutover), hand-built with the real `wolfSSL_lib_version` symbol."""
    data = b"\x00wolfSSL_lib_version\x00" + b"\x005.7.3\x00"
    fingerprints = find_library_fingerprints(data)
    wolfssl = next(fp for fp in fingerprints if fp.name == "wolfSSL")
    assert wolfssl.version == "5.7.3"
    assert wolfssl.confidence is Confidence.HIGH


@_corpus_required
def test_real_libsodium_fixture_yields_high_confidence_version() -> None:
    data = _LIBSODIUM_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    libsodium = next(fp for fp in fingerprints if fp.name == "libsodium")
    assert libsodium.version == "1.0.20"
    assert libsodium.confidence is Confidence.HIGH


@_corpus_required
def test_real_mbedtls_fixture_yields_high_confidence_version_no_pqc_cutover_modeled() -> None:
    data = _MBEDTLS_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    mbedtls = next(fp for fp in fingerprints if fp.name == "mbedTLS")
    assert mbedtls.version == "3.6.2"
    assert mbedtls.confidence is Confidence.HIGH


@_corpus_required
def test_real_boringssl_fixture_is_attributed_and_does_not_double_attribute_openssl() -> None:
    """BoringSSL is identified, with no extra OpenSSL fingerprint from its OpenSSL-named symbols."""
    data = _BORINGSSL_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    names = [fp.name for fp in fingerprints]
    assert "BoringSSL" in names
    assert "OpenSSL" not in names


def test_stripped_negative_control_produces_no_fingerprint_not_a_crash() -> None:
    """The no-crypto negative control gives no fingerprint and no error."""
    data = (_NATIVE_FIXTURES / "libexample_elf_x86_64.so").read_bytes()
    assert find_library_fingerprints(data) == ()


@pytest.mark.parametrize(
    ("symbol", "version"),
    [
        (b"wolfSSL_lib_version", b"5.7.4"),
        (b"sodium_version_string", b"1.0.20"),
        (b"gnutls_global_init", b"3.8.9"),
        (b"NSS_Init", b"3.125"),
    ],
)
def test_bare_version_libraries_need_a_corroborating_symbol_in_the_same_window(
    symbol: bytes, version: bytes
) -> None:
    """A bare X.Y.Z needs a corroborating symbol: without it nothing; with it HIGH."""
    version_only = b"\x00" + version + b"\x00"
    without_symbol = find_library_fingerprints(version_only)
    assert without_symbol == ()

    with_symbol = find_library_fingerprints(b"\x00" + symbol + b"\x00" + version_only)
    matched = next(fp for fp in with_symbol if fp.version == version.decode("ascii"))
    assert matched.confidence is Confidence.HIGH
    assert matched.source == "version_string"


@_deb_fixtures_required
def test_real_gnutls_fixture_yields_high_confidence_version() -> None:
    """GnuTLS 3.8.13 (`libgnutls30t64_3.8.13-1_amd64.deb`): bare version + symbol, HIGH."""
    data = _GNUTLS_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    gnutls = next(fp for fp in fingerprints if fp.name == "GnuTLS")
    assert gnutls.version == "3.8.13"
    assert gnutls.confidence is Confidence.HIGH
    assert gnutls.source == "version_string"


def test_gnutls_full_banner_hand_built_fixture() -> None:
    """The `GNUTLS_VERSION` literal shape in isolation."""
    data = b"\x00gnutls_global_init\x00\x003.8.9\x00"
    fingerprints = find_library_fingerprints(data)
    gnutls = next(fp for fp in fingerprints if fp.name == "GnuTLS")
    assert gnutls.version == "3.8.9"


@_deb_fixtures_required
def test_real_nss_fixture_yields_high_confidence_two_component_version() -> None:
    """NSS (`libnss3_3.127-1_amd64.deb`) reports the two-component version "3.127"."""
    data = _NSS_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    nss = next(fp for fp in fingerprints if fp.name == "NSS")
    assert nss.version == "3.127"
    assert nss.confidence is Confidence.HIGH
    assert nss.source == "version_string"


def test_nss_full_banner_hand_built_fixture() -> None:
    """The `NSS_VERSION` literal shape in isolation."""
    data = b"\x00NSS_Init\x00\x003.125\x00"
    fingerprints = find_library_fingerprints(data)
    nss = next(fp for fp in fingerprints if fp.name == "NSS")
    assert nss.version == "3.125"


@_deb_fixtures_required
def test_real_botan_fixture_falls_back_to_symbol_only_beyond_the_window() -> None:
    """Botan 2.19.5 (`libbotan-2-19_2.19.5+dfsg-4_amd64.deb`): symbol-only, LOW, no version.

    The banner is at offset 4,903,576 (past 4 MiB); `botan_version_string` is at 294,909."""
    data = _BOTAN_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    botan = next(fp for fp in fingerprints if fp.name == "Botan")
    assert botan.version is None
    assert botan.confidence is Confidence.LOW
    assert botan.source == "symbol_marker"


def test_botan_full_banner_hand_built_fixture() -> None:
    """The `BOTAN_FULL_VERSION_STRING` shape ("Botan <version>") gives HIGH within the window."""
    data = b"\x00botan_version_string\x00Botan 3.6.1\x00"
    fingerprints = find_library_fingerprints(data)
    botan = next(fp for fp in fingerprints if fp.name == "Botan")
    assert botan.version == "3.6.1"
    assert botan.confidence is Confidence.HIGH


@_deb_fixtures_required
def test_real_libtomcrypt_fixture_yields_high_confidence_version() -> None:
    """LibTomCrypt 1.18.2 (`libtomcrypt1_1.18.2+dfsg-7build2_amd64.deb`): banner in window, HIGH."""
    data = _LIBTOMCRYPT_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    ltc = next(fp for fp in fingerprints if fp.name == "LibTomCrypt")
    assert ltc.version == "1.18.2"
    assert ltc.confidence is Confidence.HIGH
    assert ltc.source == "version_string"


def test_libtomcrypt_full_banner_hand_built_fixture() -> None:
    """The `crypt_build_settings` literal shape in isolation."""
    data = b"\x00LibTomCrypt 1.18.2 (www.libtom.net)\n\x00"
    fingerprints = find_library_fingerprints(data)
    ltc = next(fp for fp in fingerprints if fp.name == "LibTomCrypt")
    assert ltc.version == "1.18.2"
    assert ltc.confidence is Confidence.HIGH


def _names(data: bytes) -> set[str]:
    return {fp.name for fp in find_library_fingerprints(data)}


@pytest.mark.parametrize(
    "blob",
    [
        b"\x00gnutls_init\x00",  # GnuTLS's own API
        b"\x00aead_tls_init\x00",  # a BoringSSL internal
        b"\x00dtls_initial_state\x00",  # Botan
    ],
)
def test_symbols_match_whole_names_not_substrings(blob: bytes) -> None:
    # `tls_init` as a raw substring once attributed LibreSSL to all three.
    assert "LibreSSL" not in _names(blob)


@pytest.mark.parametrize(
    "blob",
    [
        b"\x00tls_init\x00",  # ELF .dynstr
        b"\x00_tls_init\x00",  # Mach-O leading underscore
        b"\x00__imp_tls_init\x00",  # PE import thunk
        b"\x00tls_init@@LIBTLS_1\x00",  # GNU symbol version suffix
    ],
)
def test_whole_name_matching_allows_toolchain_decorations(blob: bytes) -> None:
    assert "LibreSSL" in _names(blob)


def test_itanium_mangled_prefix_still_matches() -> None:
    assert "Crypto++" in _names(b"\x00_ZN8CryptoPP3AES4BaseE\x00")


def test_nettle_reports_no_version_it_cannot_read() -> None:
    # Nettle embeds no version string; a bare-number pattern once reported
    # "1.3" (from an OID) as Nettle's version at HIGH confidence.
    blob = b"\x00nettle_sha256_init\x00" + b"\x00TLS1.3\x00" + b"\x00 1.3.6.1.4 \x00"
    [nettle] = [fp for fp in find_library_fingerprints(blob) if fp.name == "Nettle"]
    assert nettle.version is None
    assert nettle.confidence is Confidence.LOW


def test_libressl_banner_suppresses_the_redundant_openssl_attribution() -> None:
    blob = b"\x00LibreSSL 3.8.2\x00EVP_EncryptUpdate\x00SSL_CTX_new\x00"
    assert _names(blob) >= {"LibreSSL"}
    assert "OpenSSL" not in _names(blob)


def test_libtls_symbol_alone_does_not_hide_openssl() -> None:
    # libretls exports libtls's API on top of real OpenSSL: a symbol-only
    # LibreSSL match is not proof the OpenSSL surface belongs to LibreSSL.
    blob = b"\x00tls_init\x00EVP_EncryptUpdate\x00SSL_CTX_new\x00RSA_public_encrypt\x00"
    assert {"LibreSSL", "OpenSSL"} <= _names(blob)
