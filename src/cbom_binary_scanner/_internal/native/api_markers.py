"""Crypto API symbol markers: OS crypto APIs, PKCS#11, OpenSSL (architecture doc §7, tier N2).

- Symbols that belong to exactly one `x1/profiles.py` profile name that
  algorithm (`_build_profile_symbol_map`).
- Symbols listed by several profiles (e.g. `EC_KEY_new_by_curve_name`) name
  no single algorithm; they fall through to `_GENERIC_MARKERS`.
- `_GENERIC_MARKERS`: precise markers that name no specific algorithm
  (Windows CNG calls, PKCS#11 operations, bignum modexp). A starter set.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

from cbom_binary_scanner._internal.native.placement import image_bytes
from cbom_binary_scanner._internal.x1.compiled import SYMBOL_ATTRIBUTION
from cbom_binary_scanner._internal.x1.schema import DetectionProfile


class ApiFamily(Enum):
    WINDOWS_CNG = "windows_cng"
    WINDOWS_CAPI = "windows_capi"
    APPLE_COMMON_CRYPTO = "apple_common_crypto"
    PKCS11 = "pkcs11"
    GENERIC_ASYMMETRIC_OPERATION = "generic_asymmetric_operation"
    BIGNUM_MODEXP = "bignum_modexp"


# Every string is matched as an exact ASCII substring against the raw bytes
# — these are exported/imported symbol names or well-known literal strings,
# not patterns. None of these name one specific algorithm (that's what the
# profile-derived map below is for) — they prove "this API family is used",
# nothing more specific.
_GENERIC_MARKERS: dict[ApiFamily, tuple[str, ...]] = {
    ApiFamily.WINDOWS_CNG: (
        "BCryptOpenAlgorithmProvider",
        "BCryptGenerateKeyPair",
        "BCryptEncrypt",
        "BCryptDecrypt",
        "NCryptOpenStorageProvider",
    ),
    # advapi32.dll exports, as windows-rs declares them (dossier 0013).
    ApiFamily.WINDOWS_CAPI: (
        "CryptAcquireContextW",
        "CryptAcquireContextA",
        "CryptCreateHash",
        "CryptGenKey",
        "CryptImportKey",
        "CryptDeriveKey",
        "CryptEncrypt",
        "CryptDecrypt",
    ),
    ApiFamily.APPLE_COMMON_CRYPTO: (
        "CCCryptorCreate",
        "CCCryptorCreateWithMode",
        "CCKeyDerivationPBKDF",
    ),
    ApiFamily.PKCS11: (
        "C_GenerateKeyPair",
        "C_Encrypt",
        "C_Sign",
        "CKM_RSA_PKCS",
        "CKM_AES_CBC",
    ),
    ApiFamily.GENERIC_ASYMMETRIC_OPERATION: (
        "EVP_PKEY_keygen",
        "EVP_PKEY_CTX_new_id",
        "EVP_DigestSignInit",
        "ECDSA_do_sign",
        "ECDH_compute_key",
        "SSL_get_current_cipher",
        "EC_KEY_new_by_curve_name",
    ),
    # Handoff doc §7.4: "almost nothing but asymmetric crypto calls modexp".
    ApiFamily.BIGNUM_MODEXP: (
        "BN_mod_exp",
        "BN_mod_exp_mont_consttime",
        "__gmpz_powm",
        "mbedtls_mpi_exp_mod",
        "EC_POINT_mul",
    ),
}


def _build_profile_symbol_map(profiles: tuple[DetectionProfile, ...]) -> dict[str, str]:
    """symbol -> registry_ref for symbols claimed by exactly one profile.

    This defines the rule. The shipped map is precompiled in `x1/compiled.py`
    so a newly ambiguous symbol shows up in review; a test checks the two agree.
    """
    claims: dict[str, list[str]] = {}
    for profile in profiles:
        for symbol in profile.symbols:
            claims.setdefault(symbol, []).append(profile.registry_ref)
    return {symbol: refs[0] for symbol, refs in claims.items() if len(refs) == 1}


_PROFILE_SYMBOLS = SYMBOL_ATTRIBUTION


@dataclass(frozen=True)
class ApiMarkerHit:
    marker: str
    registry_ref: str | None  # set iff this symbol uniquely identifies one profile
    family: ApiFamily | None  # set for generic (non-profile-specific) markers


# An identifier as a string table stores it. Symbol tables, PE import/export
# name tables and Mach-O string tables all delimit names with non-identifier
# bytes (NUL, mostly), so one pass yields every name the binary carries.
_IDENTIFIER_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{2,}")
# A source file's name, as an ELF FILE symbol stores it (`aes_encrypt_function_name_decoy.c`).
_SOURCE_FILE_RE = re.compile(
    rb"(?<![\w.])([A-Za-z_][A-Za-z0-9_]{2,})\.(?:c|cc|cpp|cxx|h|hpp|s|S|asm|m|mm|rs|go)\x00"
)
# Toolchain decorations in front of a C name: PE import thunks; any further
# leading underscores (Mach-O, 32-bit PE, and internal `__name` aliases such
# as OpenSSL's `__KeccakF1600`) are stripped after these.
_DECORATIONS = (b"__imp__", b"__imp_")
_ITANIUM_PREFIXES = (b"_Z", b"__Z")  # ELF/PE, and Mach-O's extra underscore


def _itanium_components(token: bytes) -> list[bytes]:
    """Source names in an Itanium-mangled symbol (`<length><name>` each).

    `_ZN5Botan6Sodium18crypto_hash_sha256EPhPKhm` -> Botan, Sodium, crypto_hash_sha256.
    Each component is matched as a whole name."""
    components = []
    i = 2
    while i < len(token):
        if not 0x30 <= token[i] <= 0x39:
            i += 1
            continue
        j = i
        while j < len(token) and 0x30 <= token[j] <= 0x39:
            j += 1
        length = int(token[i:j])
        name = token[j : j + length]
        if length and len(name) == length and not 0x30 <= name[0] <= 0x39:
            components.append(name)
            i = j + length
        else:
            i = j
    return components


def itanium_markers(token: bytes) -> set[bytes]:
    """Markers from an Itanium-mangled name: each component and each `Outer::Inner` pair.

    `Botan::Twofish` exists only where the class does; bare `Twofish` also
    appears in help text.
    """
    components = _itanium_components(token)
    markers = set(components)
    markers.update(a + b"::" + b for a, b in itertools.pairwise(components))
    return markers


def symbol_tokens(data: bytes) -> frozenset[str]:
    """Every identifier-like string in `data`, plus each with toolchain decoration removed.

    Matching against this set gives whole-name matching (a substring search
    found `tls_init` inside `gnutls_init`) and one pass over the binary however
    large the vocabulary (per-marker search took 1.2 s for 214 symbols on 21 MiB).
    """
    tokens: set[bytes] = set(_IDENTIFIER_RE.findall(data))
    # A source file's name names no code: a stem seen nowhere but in front of a source
    # extension is not a name (dossier 0028).
    for stem in set(_SOURCE_FILE_RE.findall(data)):
        if not re.search(rb"(?<![\w.])" + re.escape(stem) + rb"(?![\w.])", data):
            tokens.discard(stem)
    for token in tuple(tokens):
        if token.startswith(_ITANIUM_PREFIXES):
            tokens.update(itanium_markers(token))
            continue
        bare = token
        for decoration in _DECORATIONS:
            if bare.startswith(decoration):
                bare = bare[len(decoration) :]
                break
        bare = bare.lstrip(b"_")
        if bare and bare != token:
            tokens.add(bare)
    return frozenset(t.decode("ascii") for t in tokens)


class MarkerIndex:
    """Match a fixed marker vocabulary against a binary's names.

    A marker matches a name equal to it, or containing it as whole
    underscore-delimited segments: `gnutls_hkdf_expand` and `ossl_ed25519_sign`
    match, but `gnutls_init` (gnu+tls_init) does not.

    Indexed by first segment so each name is walked once (materialising all
    segment runs cost 5 s and 180 MiB on a 21 MiB archive).
    """

    def __init__(self, markers: Iterable[str]) -> None:
        self._markers = frozenset(markers)
        self._single_segment = frozenset(m for m in self._markers if "_" not in m)
        self._by_first_segment: dict[str, list[tuple[str, ...]]] = {}
        for marker in self._markers:
            segments = tuple(marker.split("_"))
            if len(segments) > 1 and all(segments):
                self._by_first_segment.setdefault(segments[0], []).append(segments)

    def matches(self, tokens: frozenset[str]) -> frozenset[str]:
        found = set(self._markers & tokens)
        for token in tokens:
            if "_" not in token:
                continue
            segments = token.split("_")
            found.update(self._single_segment.intersection(segments))
            for i, segment in enumerate(segments):
                for candidate in self._by_first_segment.get(segment, ()):
                    if tuple(segments[i : i + len(candidate)]) == candidate:
                        found.add("_".join(candidate))
        return frozenset(found)


_INDEX = MarkerIndex(
    [*_PROFILE_SYMBOLS, *(m for markers in _GENERIC_MARKERS.values() for m in markers)]
)


def find_api_markers(data: bytes) -> tuple[ApiMarkerHit, ...]:
    """Markers named in the program image.

    Debug info, compiler banners and gccgo export data are excluded
    (`placement.image_bytes`). Unreadable formats are matched whole."""
    image = image_bytes(data)
    matched = _INDEX.matches(symbol_tokens(data if image is None else image))
    hits = [
        ApiMarkerHit(marker=symbol, registry_ref=registry_ref, family=None)
        for symbol, registry_ref in _PROFILE_SYMBOLS.items()
        if symbol in matched
    ]
    hits.extend(
        ApiMarkerHit(marker=marker, registry_ref=None, family=family)
        for family, markers in _GENERIC_MARKERS.items()
        for marker in markers
        if marker in matched
    )
    return tuple(hits)
