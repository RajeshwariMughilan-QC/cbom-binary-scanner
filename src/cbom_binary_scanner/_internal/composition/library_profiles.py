"""Hand-curated crypto-library fingerprint profiles (M5), mirroring
``x1/profiles.py``'s ``DetectionProfile`` pattern: every table entry cites
its own source, nothing is guessed, and gaps are left empty rather than
papered over.

**Build vs. integrate.** ``cve-bin-tool`` was investigated and rejected
(GPL-3.0-or-later, CLI-only, no stable Python API, requires system binaries,
defaults to a live network CVE-DB fetch, and its checkers cover almost
nothing cryptography-relevant) — see
docs/decisions/0007-composition-fingerprinting-scope.md. Its regexes were
used only as a pointer to *which* library had a viable signal, then
re-derived clean-room from each library's own real source/headers, so
nothing GPL-derived enters this codebase.

**Two real signal shapes, not one** (confirmed from primary source, not
assumed uniform):

- **Full banners** — the library name and version are compiled into one
  literal (OpenSSL, mbedTLS, Botan, LibTomCrypt, and BoringSSL's own
  name-only banner) — a match on ``version_patterns`` alone is
  attributable to that library, no corroboration needed.
- **Bare semver** — wolfSSL, libsodium, GnuTLS, NSS. Their version macro
  (``LIBWOLFSSL_VERSION_STRING``, ``SODIUM_VERSION_STRING``,
  ``GNUTLS_VERSION``, ``NSS_VERSION``) is a bare ``X.Y.Z`` string with no
  library-name text baked in, so a version-pattern match by itself proves
  nothing — it needs a corroborating ``symbols`` hit in the same scan
  window (``bare_version=True`` marks these five profiles for
  ``scanner.py``).

**BoringSSL's discriminator, corrected against real ground truth.** The
original candidate discriminator, the C preprocessor macro
``OPENSSL_IS_BORINGSSL`` (``include/openssl/is_boringssl.h``), is used only
in ``#ifdef`` guards — it is never emitted as a linker symbol or string, so
it cannot appear in a compiled binary's byte stream at all. Confirmed
directly against this project's own real corpus fixture
(``corpus/build/boringssl/gcc-O0/libcrypto.a``): grepping for the macro name
found nothing, while the literal ``BoringSSL`` (part of the library's own
``OpenSSL_version()``-style version-info string table: ``"BoringSSL\\0
compiler: n/a\\0built on: n/a\\0platform: n/a\\0..."``) is genuinely
present. The compound sentence originally cited for this table
(``"OpenSSL 1.1.1 (compatible; BoringSSL)"``) was NOT found in this real
build either — it may exist in other BoringSSL build configurations, so it
stays as an additional candidate pattern, but the discriminator this
codebase actually relies on is the bare ``BoringSSL`` name literal, which
*is* independently confirmed present.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class CapabilityCutover:
    """One "as of this version, this library gained these algorithms" fact
    — a hand-citable engineering event, not a guess. ``version_floor`` is
    the first version (inclusive) that has ``algorithms_added``."""

    version_floor: tuple[int, int, int]
    algorithms_added: tuple[str, ...]
    source: str


@dataclass(frozen=True)
class LibraryProfile:
    name: str
    ecosystem: str  # "native" | "maven"
    version_patterns: tuple[re.Pattern[bytes], ...]
    symbols: tuple[str, ...]
    discriminator_symbol: str | None
    bare_version: bool
    capability_cutovers: tuple[CapabilityCutover, ...]
    sources: tuple[str, ...]


# --- OpenSSL -----------------------------------------------------------

OPENSSL_PROFILE = LibraryProfile(
    name="OpenSSL",
    ecosystem="native",
    version_patterns=(
        re.compile(rb"OpenSSL 1\.\d\.\d[a-z]?  \d{1,2} \w{3} \d{4}"),
        re.compile(rb"OpenSSL 3\.\d+\.\d+ \d{1,2} \w{3} \d{4}"),
    ),
    symbols=("EVP_EncryptUpdate", "SSL_CTX_new", "RSA_public_encrypt"),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(
        CapabilityCutover(
            version_floor=(3, 5, 0),
            algorithms_added=("ML-KEM", "ML-DSA", "SLH-DSA"),
            source=(
                "openssl-library.org 3.5 release notes (2025-04-08): FIPS 203/204/205 "
                "(ML-KEM, ML-DSA, SLH-DSA); default hybrid key exchange X25519MLKEM768"
            ),
        ),
    ),
    sources=(
        "OpenSSL's OPENSSL_VERSION_TEXT / SSLeay_version() banner format, confirmed "
        "against a real compiled corpus/build/openssl/gcc-O0/libcrypto.a "
        "(literal found: 'OpenSSL 3.3.2 3 Sep 2024')",
    ),
)

# --- BoringSSL -----------------------------------------------------------

BORINGSSL_PROFILE = LibraryProfile(
    name="BoringSSL",
    ecosystem="native",
    version_patterns=(
        # Confirmed present in the real corpus fixture (see module docstring).
        re.compile(rb"BoringSSL"),
        # Additional candidate literal cited from other BoringSSL build
        # configurations — not found in this project's own corpus fixture,
        # kept as a secondary pattern rather than discarded outright.
        re.compile(rb"OpenSSL 1\.1\.1 \(compatible; BoringSSL\)"),
    ),
    symbols=("EVP_AEAD_CTX_seal", "OPENSSL_IS_BORINGSSL"),
    # See module docstring: OPENSSL_IS_BORINGSSL never appears in a compiled
    # binary (it's a preprocessor macro, not a symbol) — the discriminator
    # actually used by scanner.py is the literal name below, which real
    # inspection confirmed is present.
    discriminator_symbol="BoringSSL",
    bare_version=False,
    capability_cutovers=(),  # BoringSSL has no independent version number to
    # gate a cutover on — Kyber768 since 2023, later X25519MLKEM768 — this is
    # capability *presence*, not a version-number cutover; not modeled here
    # rather than guessed (see docs/decisions/0007).
    sources=(
        "BoringSSL's own version-info string table ('BoringSSL\\0compiler: "
        "n/a\\0built on: n/a\\0platform: n/a\\0...'), confirmed against a real "
        "compiled corpus/build/boringssl/gcc-O0/libcrypto.a",
    ),
)

# --- wolfSSL ---------------------------------------------------------------

WOLFSSL_PROFILE = LibraryProfile(
    name="wolfSSL",
    ecosystem="native",
    version_patterns=(re.compile(rb"\d+\.\d+\.\d+"),),
    symbols=("wc_AesEncrypt", "wc_RsaSSL_Sign", "wolfSSL_lib_version"),
    discriminator_symbol=None,
    bare_version=True,  # LIBWOLFSSL_VERSION_STRING carries no "wolfSSL" text
    capability_cutovers=(
        CapabilityCutover(
            version_floor=(5, 7, 4),
            algorithms_added=("ML-KEM",),
            source="wolfSSL 5.7.4 release notes: FIPS-203 ML-KEM support",
        ),
        CapabilityCutover(
            version_floor=(5, 8, 0),
            algorithms_added=("Hybrid-PQC-TLS",),
            source=(
                "wolfSSL 5.8.0 release notes: hybrid PQC/classical TLS key exchange "
                "(not part of the ML-KEM/ML-DSA/SLH-DSA family constrain.py checks)"
            ),
        ),
    ),
    sources=(
        "LIBWOLFSSL_VERSION_STRING (wolfssl/version.h), confirmed against a real "
        "compiled corpus/build/wolfssl/gcc-O0/libwolfssl.a (literal found: '5.7.4', "
        "adjacent to wolfSSL_lib_version's return value)",
    ),
)

# --- libsodium ---------------------------------------------------------

LIBSODIUM_PROFILE = LibraryProfile(
    name="libsodium",
    ecosystem="native",
    version_patterns=(re.compile(rb"\d+\.\d+\.\d+"),),
    symbols=("crypto_secretbox_easy", "crypto_box_keypair", "sodium_version_string"),
    discriminator_symbol=None,
    bare_version=True,  # SODIUM_VERSION_STRING carries no "libsodium" text
    capability_cutovers=(),  # libsodium's PQC support (crypto_kem_mlkem768_*)
    # is resolved by symbol presence, not a version-number cutover (see
    # docs/decisions/0007) — correctly left empty rather than modeled with a
    # version-floor mechanism that doesn't fit the real signal shape.
    sources=(
        "SODIUM_VERSION_STRING (sodium/version.h), confirmed against a real "
        "compiled corpus/build/libsodium/gcc-O0/libsodium.a (literal found: "
        "'1.0.20', adjacent to sodium_version_string's return value)",
    ),
)

# --- mbedTLS ---------------------------------------------------------------

MBEDTLS_PROFILE = LibraryProfile(
    name="mbedTLS",
    ecosystem="native",
    version_patterns=(re.compile(rb"Mbed TLS \d+\.\d+\.\d+"),),
    symbols=("mbedtls_ssl_handshake", "mbedtls_aes_crypt_cbc"),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),  # no PQC support as of the versions checked —
    # used as a negative/"predates PQC" signal only.
    sources=(
        "MBEDTLS_VERSION_STRING_FULL (mbedtls/version.h), confirmed against a "
        "real compiled corpus/build/mbedtls/gcc-O0/libmbedcrypto.a (literal "
        "found: 'Mbed TLS 3.6.2')",
    ),
)

# --- Botan -------------------------------------------------------------

BOTAN_PROFILE = LibraryProfile(
    name="Botan",
    ecosystem="native",
    version_patterns=(re.compile(rb"Botan \d+\.\d+\.\d+"),),
    symbols=("botan_version_string", "botan_hash_init", "botan_pubkey_load_rsa"),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),  # no confirmed single-version PQC cutover — Kyber/
    # ML-KEM support, where present, is experimental-module-gated, not a
    # clean version boundary.
    sources=(
        "Botan::version_cstr()/botan_version_string() return "
        'BOTAN_FULL_VERSION_STRING, confirmed built as "Botan %s" %% '
        "Version.short_version_string() in configure.py (not independently "
        "re-verified against a compiled Botan binary this session — see "
        "docs/decisions/0007 and tests/_internal/composition/test_scanner.py)",
    ),
)

# --- LibTomCrypt -------------------------------------------------------

LIBTOMCRYPT_PROFILE = LibraryProfile(
    name="LibTomCrypt",
    ecosystem="native",
    version_patterns=(re.compile(rb"LibTomCrypt \d+\.\d+\.\d+"),),
    symbols=("register_cipher", "rijndael_setup", "rsa_make_key", "crypt_build_settings"),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),  # no PQC support as of versions checked.
    sources=(
        "crypt_build_settings (src/misc/crypt/crypt.c): "
        '"LibTomCrypt " SCRYPT " (www.libtom.net)\\n", where SCRYPT is '
        "tomcrypt.h's version macro — a real, always-compiled-in global "
        "string (not independently re-verified against a compiled LibTomCrypt "
        "binary this session — see docs/decisions/0007)",
    ),
)

# --- GnuTLS ------------------------------------------------------------

GNUTLS_PROFILE = LibraryProfile(
    name="GnuTLS",
    ecosystem="native",
    version_patterns=(re.compile(rb"\d+\.\d+\.\d+"),),
    symbols=(
        "gnutls_global_init",
        "gnutls_check_version",
        "gnutls_handshake",
        "gnutls_certificate_allocate_credentials",
    ),
    discriminator_symbol=None,
    bare_version=True,  # GNUTLS_VERSION ("@VERSION@") carries no "GnuTLS" text
    capability_cutovers=(),  # no PQC support as of versions checked.
    sources=(
        "GNUTLS_VERSION (lib/includes/gnutls/gnutls.h.in): "
        '#define GNUTLS_VERSION "@VERSION@" — a bare semver, no library-name '
        "text (not independently re-verified against a compiled GnuTLS binary "
        "this session — see docs/decisions/0007)",
    ),
)

# --- NSS -----------------------------------------------------------------

NSS_PROFILE = LibraryProfile(
    name="NSS",
    ecosystem="native",
    # NSS's own cited macro value is "3.125" -- real two-component
    # versioning (major.minor, no patch digit), unlike every other
    # bare-version library in this table (wolfSSL/libsodium/GnuTLS all cite
    # a real three-component X.Y.Z). The regex here is corrected to match
    # NSS's own real shape (an optional third component) rather than
    # reusing the generic three-part pattern the source table describes for
    # the *other* bare-version libraries — matching the actual cited macro
    # text, not a copy-pasted shape that would never match it.
    version_patterns=(re.compile(rb"\d+\.\d+(?:\.\d+)?"),),
    symbols=("NSS_Init", "NSS_GetVersion", "PK11_GenerateKeyPair"),
    discriminator_symbol=None,
    bare_version=True,  # NSS_VERSION is also bare, no "NSS" text
    capability_cutovers=(),  # no PQC support as of versions checked.
    sources=(
        'NSS_VERSION (lib/nss/nss.h): #define NSS_VERSION "3.125" ...; '
        "NSS_GetVersion() (lib/nss/nssinit.c) just returns it (not "
        "independently re-verified against a compiled NSS binary this "
        "session — see docs/decisions/0007)",
    ),
)

# --- BouncyCastle (JVM, via META-INF/MANIFEST.MF, not byte scanning) -------

BOUNCYCASTLE_PROFILE = LibraryProfile(
    name="BouncyCastle",
    ecosystem="maven",
    version_patterns=(),  # resolved by jvm_manifest.find_bouncycastle_version, not regex
    symbols=(),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),  # BC's PQC support is API-surface, not a single
    # cutover version — left unresolved this phase, same "leave empty rather
    # than guess" rule as M8.
    sources=(
        "Bundle-Version manifest key, confirmed by direct inspection of the "
        "pinned bcprov-jdk18on-1.78.1.jar's real META-INF/MANIFEST.MF "
        "(Bundle-Version: 1.78.1; Implementation-Version absent)",
    ),
)

# --- LibreSSL -----------------------------------------------------------
# Symbols are libtls's (LibreSSL's own TLS API). `EVP_AEAD_CTX_init` was
# dropped: BoringSSL and AWS-LC export it too, so it named every BoringSSL
# build LibreSSL.

LIBRESSL_PROFILE = LibraryProfile(
    name="LibreSSL",
    ecosystem="native",
    version_patterns=(re.compile(rb"LibreSSL \d+\.\d+\.\d+"),),
    symbols=("tls_init", "tls_config_new"),
    discriminator_symbol="LibreSSL",
    bare_version=False,
    capability_cutovers=(),
    sources=("LibreSSL's LIBRESSL_VERSION_TEXT banner format (e.g. 'LibreSSL 3.8.2')",),
)

# --- AWS-LC -------------------------------------------------------------
# Banner only. The bare `AWS-LC` pattern (a HIGH attribution for any binary
# merely mentioning the name) and the unverified `AWS_LC_version` symbol were
# removed; `EVP_AEAD_CTX_seal` is BoringSSL's. No AWS-LC corpus build exists
# yet to confirm the banner's exact form, so this may under-report — never
# over-report.

AWS_LC_PROFILE = LibraryProfile(
    name="AWS-LC",
    ecosystem="native",
    version_patterns=(re.compile(rb"AWS-LC \d+\.\d+\.\d+"),),
    symbols=(),
    discriminator_symbol="AWS-LC",
    bare_version=False,
    capability_cutovers=(),
    sources=("AWS-LC version banner (form unverified against a corpus build)",),
)

# --- libgcrypt ----------------------------------------------------------
# Presence only. A bare X.Y.Z nearest a `gcry_*` import is, in a binary that
# merely links libgcrypt, the application's own version or its
# `gcry_check_version("1.8.0")` minimum — reported at HIGH as libgcrypt's.

LIBGCRYPT_PROFILE = LibraryProfile(
    name="libgcrypt",
    ecosystem="native",
    version_patterns=(),
    symbols=("gcry_check_version", "gcry_cipher_open", "gcry_pk_encrypt"),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),
    sources=("libgcrypt public API symbols (gcrypt.h)",),
)

# --- Crypto++ -----------------------------------------------------------
# Presence only, from its mangled namespace. Crypto++ keeps its version as an
# integer macro (CRYPTOPP_VERSION); no banner string is known to exist.

CRYPTOPP_PROFILE = LibraryProfile(
    name="Crypto++",
    ecosystem="native",
    version_patterns=(),
    symbols=("_ZN8CryptoPP",),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),
    sources=("Itanium-mangled CryptoPP:: namespace prefix",),
)

# --- Nettle -------------------------------------------------------------
# Presence only. Nettle compiles no version string (NETTLE_VERSION_MAJOR/MINOR
# are integers); the former bare `\d+\.\d+` picked "1.3" out of an OID in
# GnuTLS's code and reported it as Nettle's version at HIGH.

NETTLE_PROFILE = LibraryProfile(
    name="Nettle",
    ecosystem="native",
    version_patterns=(),
    symbols=("nettle_aes128_set_encrypt_key", "nettle_rsa_encrypt", "nettle_sha256_init"),
    discriminator_symbol=None,
    bare_version=False,
    capability_cutovers=(),
    sources=("Nettle/hogweed public API symbols",),
)

ALL_LIBRARY_PROFILES: tuple[LibraryProfile, ...] = (
    # BoringSSL, LibreSSL and AWS-LC before OpenSSL: each is evaluated first
    # so scanner.py can suppress the redundant OpenSSL attribution (BoringSSL
    # always; LibreSSL/AWS-LC only when their version banner matched).
    BORINGSSL_PROFILE,
    LIBRESSL_PROFILE,
    AWS_LC_PROFILE,
    OPENSSL_PROFILE,
    WOLFSSL_PROFILE,
    LIBSODIUM_PROFILE,
    MBEDTLS_PROFILE,
    BOTAN_PROFILE,
    LIBTOMCRYPT_PROFILE,
    GNUTLS_PROFILE,
    NSS_PROFILE,
    LIBGCRYPT_PROFILE,
    CRYPTOPP_PROFILE,
    NETTLE_PROFILE,
    BOUNCYCASTLE_PROFILE,
)
