"""``find_library_fingerprints`` against real compiled fixtures wherever
this project's corpus already has them: OpenSSL, wolfSSL, libsodium,
mbedTLS, BoringSSL (real `.a` static libraries this project's own Docker
pipeline built — see `corpus/build/manifest.json`), plus Botan, LibTomCrypt,
GnuTLS, and NSS (real, official, pre-built Debian/Ubuntu `.deb` packages —
a different but equally real provenance, fetched and SHA-256-verified by
`corpus/scripts/fetch_deb_fixtures.py`; see `corpus/build/deb_fixtures_manifest.json`
and `docs/decisions/0007-composition-fingerprinting-scope.md`). The only
places a hand-built byte string still stands in are documented per-test: the
"other side" of a PQC cutover this corpus has no real fixture for (no real
OpenSSL >=3.5.0 or wolfSSL <5.7.4 build exists here), and the bare-version
discard-rule unit tests, which are deliberately synthetic because they test
the *absence* of a real library's symbol, not its presence."""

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
    """Uses the *stripped* variant: confirmed directly (this session, via
    byte-offset inspection) that the unstripped gcc-O0 build's real banner
    ("OpenSSL 3.3.2 3 Sep 2024") sits past `_SCAN_WINDOW_BYTES` (offset
    5045742 > 4 MiB) — an honest, accepted miss per the same bounded-window
    policy `dispatch/router.py` already documents, not a bug. The stripped
    build is smaller and puts the same real banner inside the window
    (offset 2641478), giving a real end-to-end HIGH-confidence proof."""
    data = _OPENSSL_STRIPPED_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    openssl = next(fp for fp in fingerprints if fp.name == "OpenSSL")
    assert openssl.version == "3.3.2"
    assert openssl.confidence is Confidence.HIGH
    assert openssl.source == "version_string"


@_corpus_required
def test_real_openssl_unstripped_fixture_falls_back_to_symbol_only_beyond_the_window() -> None:
    """The honest degrade case for the same real library: the unstripped
    build's banner is beyond the scan window, so only the symbol-only LOW
    fallback fires — not a crash, not a wrong version."""
    data = _OPENSSL_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    openssl = next(fp for fp in fingerprints if fp.name == "OpenSSL")
    assert openssl.version is None
    assert openssl.confidence is Confidence.LOW
    assert openssl.source == "symbol_marker"


def test_openssl_3_5_0_banner_gives_high_confidence_pqc_cutover_side() -> None:
    """No real compiled OpenSSL >=3.5.0 fixture exists in this corpus (only
    openssl-3.3.2 is pinned — see corpus/recipes.py) — per the plan's
    sanctioned fallback, this uses the exact confirmed real literal cited
    from OpenSSL's own release ("OpenSSL 3.5.0 8 Apr 2025") as a pure
    regex-level unit test, not a synthetic guess. The "below cutover" side
    is proven against a real compiled binary above; only this "above"
    side lacks one."""
    data = b"garbage-prefix\x00OpenSSL 3.5.0 8 Apr 2025\x00garbage-suffix"
    fingerprints = find_library_fingerprints(data)
    openssl = next(fp for fp in fingerprints if fp.name == "OpenSSL")
    assert openssl.version == "3.5.0"
    assert openssl.confidence is Confidence.HIGH


@_corpus_required
def test_real_wolfssl_fixture_yields_high_confidence_version_not_the_toolchain_stamp() -> None:
    """Confirms the toolchain-comment collision fix (scanner.py's
    `_is_toolchain_comment_noise`): this real fixture's GCC `.comment`
    section literally contains a bare-semver-shaped false match
    ("11.4.0", from "GCC: (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0") that
    sorts earlier in the file than wolfSSL's real "5.7.4" — without the
    fix, this test fails by reporting "11.4.0" as wolfSSL's version."""
    data = _WOLFSSL_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    wolfssl = next(fp for fp in fingerprints if fp.name == "wolfSSL")
    assert wolfssl.version == "5.7.4"
    assert wolfssl.confidence is Confidence.HIGH
    assert wolfssl.source == "version_string"


def test_wolfssl_5_7_3_bare_version_with_symbol_gives_high_confidence_below_cutover_side() -> None:
    """No real wolfSSL <5.7.4 fixture is pinned in this corpus (only
    v5.7.4-stable — see corpus/recipes.py) — the "at/above cutover" side is
    proven against the real fixture above; this "below" side uses a
    hand-built byte string containing a real corroborating symbol name
    (`wolfSSL_lib_version`), per the plan's sanctioned fallback."""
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
    """BoringSSL is API-compatible with OpenSSL by design, so its real
    compiled library also exports OpenSSL-named symbols
    (`EVP_EncryptUpdate` et al., confirmed present in this same fixture) —
    without the discriminator, this binary would also produce a spurious
    LOW-confidence "OpenSSL" fingerprint alongside the correct BoringSSL
    one. `library_profiles.py`'s own docstring explains why the real
    discriminator is the "BoringSSL" name literal, not the
    OPENSSL_IS_BORINGSSL macro originally proposed (which never appears in
    a compiled binary at all)."""
    data = _BORINGSSL_A.read_bytes()
    fingerprints = find_library_fingerprints(data)
    names = [fp.name for fp in fingerprints]
    assert "BoringSSL" in names
    assert "OpenSSL" not in names


def test_stripped_negative_control_produces_no_fingerprint_not_a_crash() -> None:
    """A real binary with no crypto-library banner or symbol at all — the
    same negative-control fixture `test_pipeline.py`/`test_metadata.py`
    already use as this project's proven "no crypto here" ground truth."""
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
    """A bare X.Y.Z literal with no corroborating symbol anywhere in the
    window is discarded, not misattributed — proven both ways: absent the
    symbol, no fingerprint fires for that library at all; with it present,
    a HIGH-confidence fingerprint does."""
    version_only = b"\x00" + version + b"\x00"
    without_symbol = find_library_fingerprints(version_only)
    assert without_symbol == ()

    with_symbol = find_library_fingerprints(b"\x00" + symbol + b"\x00" + version_only)
    matched = next(fp for fp in with_symbol if fp.version == version.decode("ascii"))
    assert matched.confidence is Confidence.HIGH
    assert matched.source == "version_string"


@_deb_fixtures_required
def test_real_gnutls_fixture_yields_high_confidence_version() -> None:
    """Real official Debian package `libgnutls30t64_3.8.13-1_amd64.deb` —
    fetched and SHA-256-verified by `fetch_deb_fixtures.py`. The real bare
    `GNUTLS_VERSION` literal ("3.8.13") and `gnutls_global_init` both sit
    well inside the 4 MiB scan window in this 2.4 MB `.so`, so the
    bare-version + symbol-corroboration path fires end to end."""
    data = _GNUTLS_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    gnutls = next(fp for fp in fingerprints if fp.name == "GnuTLS")
    assert gnutls.version == "3.8.13"
    assert gnutls.confidence is Confidence.HIGH
    assert gnutls.source == "version_string"


def test_gnutls_full_banner_hand_built_fixture() -> None:
    """Documents the exact confirmed `GNUTLS_VERSION` macro shape in
    isolation, independent of the real fixture's surrounding noise (the real
    `.so` above also proves this path — see
    `test_real_gnutls_fixture_yields_high_confidence_version`)."""
    data = b"\x00gnutls_global_init\x00\x003.8.9\x00"
    fingerprints = find_library_fingerprints(data)
    gnutls = next(fp for fp in fingerprints if fp.name == "GnuTLS")
    assert gnutls.version == "3.8.9"


@_deb_fixtures_required
def test_real_nss_fixture_yields_high_confidence_two_component_version() -> None:
    """Real official Debian package `libnss3_3.127-1_amd64.deb`. Confirms
    the NSS-specific fix noted in docs/decisions/0007: NSS's real
    `NSS_VERSION` macro is genuinely two-component ("3.127"), unlike every
    other bare-version library here — this is the real value, not a
    hand-built approximation of it."""
    data = _NSS_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    nss = next(fp for fp in fingerprints if fp.name == "NSS")
    assert nss.version == "3.127"
    assert nss.confidence is Confidence.HIGH
    assert nss.source == "version_string"


def test_nss_full_banner_hand_built_fixture() -> None:
    """Documents the exact confirmed `NSS_VERSION` macro shape in isolation
    (the real `.so` above also proves this path)."""
    data = b"\x00NSS_Init\x00\x003.125\x00"
    fingerprints = find_library_fingerprints(data)
    nss = next(fp for fp in fingerprints if fp.name == "NSS")
    assert nss.version == "3.125"


@_deb_fixtures_required
def test_real_botan_fixture_falls_back_to_symbol_only_beyond_the_window() -> None:
    """Real official Debian package `libbotan-2-19_2.19.5+dfsg-4_amd64.deb`.
    Confirmed by direct byte-offset inspection this session: this real,
    unstripped 6 MB `.so`'s actual `"Botan 2.19.5"` banner sits at offset
    4903576 — past `_SCAN_WINDOW_BYTES` (4 MiB) — while
    `botan_version_string` (the FFI symbol) sits at offset 294909, well
    inside it. The honest result is the same degrade path
    `test_real_openssl_unstripped_fixture_falls_back_to_symbol_only_beyond_the_window`
    already proves for OpenSSL's own unstripped build: symbol-only, LOW
    confidence, no invented version. (No `strip` tool was available in this
    environment to produce a stripped variant that would bring the real
    banner inside the window — see docs/decisions/0007.)"""
    data = _BOTAN_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    botan = next(fp for fp in fingerprints if fp.name == "Botan")
    assert botan.version is None
    assert botan.confidence is Confidence.LOW
    assert botan.source == "symbol_marker"


def test_botan_full_banner_hand_built_fixture() -> None:
    """Proves the HIGH-confidence within-window path using the exact real,
    confirmed `BOTAN_FULL_VERSION_STRING` shape ("Botan %s" %
    short_version_string) — the real fixture above can't reach this path
    directly since its actual banner sits past the scan window."""
    data = b"\x00botan_version_string\x00Botan 3.6.1\x00"
    fingerprints = find_library_fingerprints(data)
    botan = next(fp for fp in fingerprints if fp.name == "Botan")
    assert botan.version == "3.6.1"
    assert botan.confidence is Confidence.HIGH


@_deb_fixtures_required
def test_real_libtomcrypt_fixture_yields_high_confidence_version() -> None:
    """Real official Ubuntu package
    `libtomcrypt1_1.18.2+dfsg-7build2_amd64.deb`. This `.so` is small enough
    (911 KB) that the real `crypt_build_settings` literal
    ("LibTomCrypt 1.18.2 (www.libtom.net)\\n") sits well inside the scan
    window — a real end-to-end HIGH-confidence proof, unlike Botan's larger
    build above."""
    data = _LIBTOMCRYPT_SO.read_bytes()
    fingerprints = find_library_fingerprints(data)
    ltc = next(fp for fp in fingerprints if fp.name == "LibTomCrypt")
    assert ltc.version == "1.18.2"
    assert ltc.confidence is Confidence.HIGH
    assert ltc.source == "version_string"


def test_libtomcrypt_full_banner_hand_built_fixture() -> None:
    """Documents the exact confirmed `crypt_build_settings` literal shape in
    isolation (the real `.so` above also proves this path)."""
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
