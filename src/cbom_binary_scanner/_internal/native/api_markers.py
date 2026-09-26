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

from dataclasses import dataclass
from enum import Enum

from cbom_binary_scanner._internal.x1.compiled import SYMBOL_ATTRIBUTION
from cbom_binary_scanner._internal.x1.schema import DetectionProfile


class ApiFamily(Enum):
    WINDOWS_CNG = "windows_cng"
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


def find_api_markers(data: bytes) -> tuple[ApiMarkerHit, ...]:
    hits = []
    for symbol, registry_ref in _PROFILE_SYMBOLS.items():
        if symbol.encode("ascii") in data:
            hits.append(ApiMarkerHit(marker=symbol, registry_ref=registry_ref, family=None))
    for family, markers in _GENERIC_MARKERS.items():
        for marker in markers:
            if marker.encode("ascii") in data:
                hits.append(ApiMarkerHit(marker=marker, registry_ref=None, family=family))
    return tuple(hits)
