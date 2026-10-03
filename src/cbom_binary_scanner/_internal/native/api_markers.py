"""OS crypto API / PKCS#11 / OpenSSL provider string markers (architecture
doc §7, Tier N2).

**Symbols that uniquely identify one detection profile are read directly
from ``x1/profiles.py``**, not hand-maintained here — see
``_build_profile_symbol_map``. A symbol claimed by more than one profile
(e.g. ``EC_KEY_new_by_curve_name``, which every Weierstrass-curve profile
lists — it's a generic entry point, not curve-specific) is *not* resolved to
any single profile; it falls through to the generic-marker table below
instead. This is "refuse to over-specify" applied to symbol matching, the
same principle the type-level family/specific guard (Phase 1) enforces for
hypotheses generally — just not something the type system can catch here,
since it depends on the *data* (how many profiles list a symbol), not the
type.

The remaining table (``_GENERIC_MARKERS``) is for markers that are
cheap, high-precision, and real, but don't name one specific algorithm even
in principle — a Windows CNG call, a PKCS#11 operation, or a bignum modexp
(handoff doc §7.4: "almost nothing but asymmetric crypto calls modexp",
true, but it doesn't say *which* asymmetric algorithm). A starter set, not
an exhaustive API surface.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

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
    """symbol -> registry_ref, but only for symbols exactly one profile
    claims — a symbol two or more profiles list (e.g. a generic curve API
    entry point) can't honestly be resolved to a single algorithm.

    The shipped map is compiled (`x1/compiled.py`) rather than computed
    here at import time, so that the *excluded* set is visible in a diff:
    adding a profile that silently makes an existing symbol ambiguous is a
    real regression in attribution, and it should show up in review rather
    than only as a detection that quietly stopped naming its algorithm.
    This function stays as the definition of the rule, and a test asserts
    the compiled table matches what it computes over `ALL_PROFILES`.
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
# Toolchain decorations in front of a C name: PE import thunks; any further
# leading underscores (Mach-O, 32-bit PE, and internal `__name` aliases such
# as OpenSSL's `__KeccakF1600`) are stripped after these.
_DECORATIONS = (b"__imp__", b"__imp_")
_ITANIUM_PREFIXES = (b"_Z", b"__Z")  # ELF/PE, and Mach-O's extra underscore


def _itanium_components(token: bytes) -> list[bytes]:
    """The source names inside an Itanium-mangled C++ symbol, which encodes
    each as `<length><name>`: `_ZN5Botan6Sodium18crypto_hash_sha256EPhPKhm`
    -> Botan, Sodium, crypto_hash_sha256. A component is a whole name, so it
    is matched exactly like any C symbol; nothing is matched inside one."""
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
    """What an Itanium-mangled name contributes: each source-name component,
    and each adjacent pair qualified as `Outer::Inner`.

    The qualified pair is what lets a C++ class name be evidence: `Twofish`
    alone is a bare algorithm name that help text and name tables also carry,
    while `Botan::Twofish` only exists where the class does.
    """
    components = _itanium_components(token)
    markers = set(components)
    markers.update(a + b"::" + b for a, b in itertools.pairwise(components))
    return markers


def symbol_tokens(data: bytes) -> frozenset[str]:
    """Every identifier-shaped string in `data`, plus each one with its
    toolchain decoration removed.

    Matching markers against this set rather than searching for each marker
    as a raw substring does two things. It is whole-name matching — a
    substring search reported `aes_desc` inside `gnutls_aes_desc` and
    `tls_init` inside `gnutls_init`. And it is one pass over the binary
    however large the vocabulary grows, where a search per marker grew with
    the symbol table (1.2 s for 214 symbols over a 21 MiB archive).
    """
    tokens: set[bytes] = set(_IDENTIFIER_RE.findall(data))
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
    """Matches a fixed vocabulary of markers against a binary's names.

    A marker matches a name that *is* the marker, or that contains it as a
    run of whole underscore-delimited segments. Libraries namespace one API
    inside another's names — `gnutls_hkdf_expand`, `mbedtls_rsa_gen_key`,
    `ossl_ed25519_sign` — and the segment boundary is what separates those
    from coincidences: `gnutls_init` is gnu+tls_init and `vpaes_encrypt` is
    vp+aes_encrypt, so neither yields its marker.

    Markers are indexed by first segment, so each name is walked once
    whatever the vocabulary size (materialising every segment run instead
    cost 5 s and 180 MiB on a 21 MiB C++ archive).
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
    matched = _INDEX.matches(symbol_tokens(data))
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
