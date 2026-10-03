"""The name -> quantum-risk-classification table M8 builds on (architecture
doc §12's risk table, refined against NIST's own published PQC security
strength categories — the same page CycloneDX's own
`nistQuantumSecurityLevel` schema field description links to):
Category 1 ~ AES-128 exhaustive key search, 2 ~ SHA-256/SHA3-256 collision
search, 3 ~ AES-192, 4 ~ SHA-384/SHA3-384, 5 ~ AES-256. Every entry below
cites which of these (or which classical-break fact) grounds its number —
never an invented value.

**Not the same thing as `x1/schema.py`'s `QuantumRisk` enum.** That enum is
a deliberately *coarse* 5-bucket ordinal (0/1/2/4/5, with a gap at 3) used
internally by X1 for "worse than" comparisons — it collapses real NIST
category 3 and 4 findings into the same `RESISTANT` bucket (see
`x1/profiles.py`'s `ML_KEM_768`/`ML_DSA_65`, both real category-3 algorithms
tagged `QuantumRisk.RESISTANT`). CycloneDX's `nistQuantumSecurityLevel`
wants the actual category number, so this table keeps its own precise,
individually-cited integers rather than reusing that coarser bucket. Where
an `x1` `DetectionProfile` already carries a real OID for a name this table
also covers, the OID is reused (never re-derived) — `x1` remains the single
source of truth for OIDs.

**The design rule this table exists to enforce**: a name with no entry
returns `None` from `lookup()` — never a guessed classification. A bare
name whose parameter set (key size, output size) genuinely isn't knowable
from the name alone (`"AES"`, `"Rijndael"`) gets
`nist_quantum_security_level=None` in its entry, on purpose — the
architecture doc's own rule: "when we could not resolve the parameters, we
leave the field empty rather than guessing."
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES


@dataclass(frozen=True)
class RegistryEntry:
    primitive: str  # CycloneDX algorithmProperties.primitive enum value
    algorithm_family: str | None  # a CycloneDX 1.7 algorithmFamiliesEnum value, or None
    classical_security_level: int | None  # bits
    nist_quantum_security_level: int | None  # NIST PQC category 0-5 (see module docstring)
    migration_replacement: str | None
    harvest_now_decrypt_later: bool  # used for confidentiality, not just signing/integrity
    source: str


def _x1_oid(*names: str) -> str | None:
    """Reuses an already-verified OID from an `x1` `DetectionProfile` whose
    `registry_ref` or `family` matches one of `names` — never re-derives an
    OID `x1` already owns."""
    for profile in ALL_PROFILES:
        if profile.registry_ref in names or profile.family in names:
            return profile.oids[0] if profile.oids else None
    return None


_NIST_CATEGORY_SOURCE = (
    "NIST PQC security strength categories (csrc.nist.gov/projects/"
    "post-quantum-cryptography/.../evaluation-criteria/security-(evaluation-criteria)): "
    "1~AES-128, 2~SHA-256/SHA3-256, 3~AES-192, 4~SHA-384/SHA3-384, 5~AES-256"
)

# --- Classically- or quantum-broken asymmetric algorithms (Shor's algorithm) ---
_ASYMMETRIC_BROKEN: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=None,
        nist_quantum_security_level=0,
        migration_replacement=replacement,
        harvest_now_decrypt_later=harvest,
        source="architecture doc §12: RSA/DH/DSA/ECDSA/ECDH/X25519/Ed25519 -> level 0 "
        "(Shor's algorithm)",
    )
    for name, primitive, family, replacement, harvest in (
        # CycloneDX has no bare `RSA` family: the enum splits RSA by *scheme*
        # into RSAES-OAEP / RSAES-PKCS1 / RSASSA-PKCS1 / RSASSA-PSS. A bare
        # "RSA" recovered from a binary says neither direction nor padding, so
        # it names none of the four — `None`, by the same rule this module
        # already applies to a bare "AES" key size. It previously said "RSA",
        # which is not a member and which `cyclonedx_17.py` therefore dropped
        # on the way out: the field looked set here and reached no CBOM.
        (
            "RSA",
            "pke",
            None,
            "ML-KEM (FIPS 203) for key exchange / ML-DSA (FIPS 204) for signatures",
            True,
        ),
        ("RSAPSS", "signature", "RSASSA-PSS", "ML-DSA (FIPS 204)", False),
        ("RSAOAEP", "pke", "RSAES-OAEP", "ML-KEM (FIPS 203)", True),
        ("DSA", "signature", "DSA", "ML-DSA (FIPS 204)", False),
        ("ECDSA", "signature", "ECDSA", "ML-DSA (FIPS 204)", False),
        ("ECDH", "key-agree", "ECDH", "ML-KEM (FIPS 203)", True),
        ("DH", "key-agree", None, "ML-KEM (FIPS 203)", True),
        ("DIFFIEHELLMAN", "key-agree", None, "ML-KEM (FIPS 203)", True),
        ("X25519", "key-agree", None, "ML-KEM (FIPS 203)", True),
        ("ED25519", "signature", None, "ML-DSA (FIPS 204)", False),
        (
            "EC",
            "signature",
            None,
            "ML-DSA (FIPS 204) or ML-KEM (FIPS 203), depending on usage",
            True,
        ),
    )
}

# --- Classically weak/broken symmetric and hash algorithms ---
_CLASSICALLY_WEAK: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=bits,
        nist_quantum_security_level=0,
        migration_replacement=replacement,
        harvest_now_decrypt_later=harvest,
        source=source,
    )
    for name, primitive, family, bits, replacement, harvest, source in (
        (
            "MD5",
            "hash",
            "MD5",
            None,
            "SHA-256 or SHA-384",
            False,
            "architecture doc §12: MD5 -> level 0 (already broken classically)",
        ),
        (
            "SHA1",
            "hash",
            "SHA-1",
            None,
            "SHA-256 or SHA-384",
            False,
            "architecture doc §12: SHA-1 -> level 0 (already broken classically)",
        ),
        (
            "HMACMD5",
            "mac",
            "MD5",
            None,
            "HMAC-SHA256",
            False,
            "inherits MD5's classical break — architecture doc §12",
        ),
        (
            "HMACSHA1",
            "mac",
            "SHA-1",
            None,
            "HMAC-SHA256",
            False,
            "inherits SHA-1's classical break — architecture doc §12",
        ),
        (
            "DES",
            "block-cipher",
            "DES",
            56,
            "AES-256",
            True,
            "DES's 56-bit key is exhaustively searchable classically (well-established, "
            "not merely quantum-weakened)",
        ),
        (
            "RC4",
            "stream-cipher",
            "RC4",
            None,
            "AES-256-GCM or ChaCha20-Poly1305",
            True,
            "RC4 has known classical keystream biases (RFC 7465) independent of quantum "
            "computing — deprecated for use in TLS",
        ),
        (
            "RC2",
            "block-cipher",
            "RC2",
            None,
            "AES-256",
            True,
            "RC2's historical deployments used 40-128 bit keys, well below modern minimums",
        ),
    )
}

# --- Symmetric ciphers where the name alone implies (or doesn't imply) key size ---
_SYMMETRIC: dict[str, RegistryEntry] = {
    "AES": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="AES",
        classical_security_level=None,
        nist_quantum_security_level=None,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source="bare 'AES' doesn't reveal 128 vs 256-bit key size — left empty per the "
        "architecture doc's explicit 'leave the field empty rather than guessing' rule",
    ),
    "RIJNDAEL": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="AES",
        classical_security_level=None,
        nist_quantum_security_level=None,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source="Rijndael is AES's original name (.NET's legacy API) — same key-size "
        "ambiguity as bare 'AES'",
    ),
    "AES128": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="AES",
        classical_security_level=128,
        nist_quantum_security_level=1,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=_NIST_CATEGORY_SOURCE + " (category 1)",
    ),
    "AES192": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="AES",
        classical_security_level=192,
        nist_quantum_security_level=3,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=_NIST_CATEGORY_SOURCE + " (category 3)",
    ),
    "AES256": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="AES",
        classical_security_level=256,
        nist_quantum_security_level=5,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=_NIST_CATEGORY_SOURCE + " (category 5)",
    ),
    "TRIPLEDES": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="3DES",
        classical_security_level=112,
        nist_quantum_security_level=None,
        migration_replacement="AES-256",
        harvest_now_decrypt_later=True,
        source="NIST SP 800-131A disallows 3DES after 2023; no NIST PQC category has "
        "been assigned to it specifically, so the quantum level is left empty rather "
        "than guessed — the classical deprecation is reported via the migration "
        "replacement instead",
    ),
    "DESEDE": RegistryEntry(  # the JCA name for the same algorithm as .NET's "TripleDES"
        primitive="block-cipher",
        algorithm_family="3DES",
        classical_security_level=112,
        nist_quantum_security_level=None,
        migration_replacement="AES-256",
        harvest_now_decrypt_later=True,
        source="same algorithm as 'TripleDES' — see that entry",
    ),
    "BLOWFISH": RegistryEntry(
        primitive="block-cipher",
        algorithm_family="Blowfish",
        classical_security_level=None,
        nist_quantum_security_level=None,
        migration_replacement="AES-256",
        harvest_now_decrypt_later=True,
        source="Blowfish's 64-bit block size is vulnerable to birthday-bound attacks "
        "(SWEET32) at the volumes modern usage involves, independent of key length",
    ),
    # `x1`'s N3b bignum scanner reports `SpecificAlgorithm.name = hit.registry_ref`
    # (confirmed in `pipeline.py`) — a distinct, lower-case, hyphenated naming
    # convention from the JVM/.NET resolvers' JCA/BCL-style names above, and
    # already real, reachable evidence today (unlike most PQC names).
    "AES256GCM": RegistryEntry(
        primitive="ae",
        algorithm_family="AES",
        classical_security_level=256,
        nist_quantum_security_level=5,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=_NIST_CATEGORY_SOURCE + " (category 5); x1's aes-256-gcm profile",
    ),
    "CHACHA20POLY1305": RegistryEntry(
        primitive="ae",
        algorithm_family=None,  # CycloneDX's algorithmFamiliesEnum has no ChaCha20 slot
        classical_security_level=256,
        nist_quantum_security_level=5,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=_NIST_CATEGORY_SOURCE + " (category 5, same 256-bit-key bucket as AES-256); "
        "x1's chacha20-poly1305 profile",
    ),
}

# --- Hash functions and their HMAC constructions (key size not a factor) ---
_HASHES: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=bits,
        nist_quantum_security_level=level,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=_NIST_CATEGORY_SOURCE + f" (category {level})",
    )
    for name, primitive, family, bits, level in (
        ("SHA256", "hash", "SHA-2", 256, 2),
        ("HMACSHA256", "mac", "SHA-2", 256, 2),
        ("SHA384", "hash", "SHA-2", 384, 4),
        ("HMACSHA384", "mac", "SHA-2", 384, 4),
        ("SHA512", "hash", "SHA-2", 512, 5),
        ("HMACSHA512", "mac", "SHA-2", 512, 5),
    )
}

# Names N3c (instruction-operand constants) can now emit that had no entry.
# Primitive and family only: each family is a value of the vendored CycloneDX
# 1.7 algorithmFamiliesEnum. Security levels are left None rather than
# inferred — NIST's PQC categories are defined against AES and SHA-256/384
# specifically, and nothing here cites a category for these.
_HASH_AND_MAC_FAMILY_ONLY: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=None,
        nist_quantum_security_level=None,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source="CycloneDX 1.7 algorithmFamiliesEnum (vendored); primitive per FIPS 180-4 / "
        "RFC 8439 / SipHash paper",
    )
    for name, primitive, family in (
        ("SHA224", "hash", "SHA-2"),
        ("SHA512224", "hash", "SHA-2"),
        ("SHA512256", "hash", "SHA-2"),
        ("SIPHASH", "mac", "SipHash"),
        ("POLY1305", "mac", "Poly1305"),
    )
}

# --- x1's other N3b bignum-scanner registry_ref names (broken by Shor's
# algorithm — curves and finite-field DH groups, same as the JVM/.NET-named
# asymmetric entries above, just under x1's own naming convention). ---
_X1_ASYMMETRIC: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=None,
        classical_security_level=None,
        nist_quantum_security_level=0,
        migration_replacement=replacement,
        harvest_now_decrypt_later=harvest,
        source="architecture doc §12: elliptic-curve/finite-field DH -> level 0 "
        "(Shor's algorithm); name matches x1's own DetectionProfile.registry_ref",
    )
    for name, primitive, replacement, harvest in (
        ("CURVE25519", "key-agree", "ML-KEM (FIPS 203)", True),
        ("SECP256R1", "key-agree", "ML-KEM (FIPS 203)", True),
        ("SECP384R1", "key-agree", "ML-KEM (FIPS 203)", True),
        ("SECP256K1", "key-agree", "ML-KEM (FIPS 203)", True),
        ("SECP521R1", "key-agree", "ML-KEM (FIPS 203)", True),
        ("X448", "key-agree", "ML-KEM (FIPS 203)", True),
        ("ED448", "signature", "ML-DSA (FIPS 204)", False),
        ("MODPGROUP14", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP16", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP1", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP2", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP5", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP15", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP17", "key-agree", "ML-KEM (FIPS 203)", True),
        ("MODPGROUP18", "key-agree", "ML-KEM (FIPS 203)", True),
        ("FFDHE2048", "key-agree", "ML-KEM (FIPS 203)", True),
        ("FFDHE3072", "key-agree", "ML-KEM (FIPS 203)", True),
        ("FFDHE4096", "key-agree", "ML-KEM (FIPS 203)", True),
        ("FFDHE6144", "key-agree", "ML-KEM (FIPS 203)", True),
        ("FFDHE8192", "key-agree", "ML-KEM (FIPS 203)", True),
    )
}
# `ed25519` (x1's registry_ref) normalizes to the same key as the JVM/.NET-style
# "Ed25519" name already registered in `_ASYMMETRIC_BROKEN` above — no separate
# entry needed.

# --- Post-quantum: final NIST-standardized names, by parameter set ---
_SLH_DSA_CATEGORY_BY_BITS = {"128": 1, "192": 3, "256": 5}  # FIPS 205 Table 2

_PQC_STANDARDIZED: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=None,
        nist_quantum_security_level=level,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source=source,
    )
    for name, primitive, family, level, source in (
        (
            "MLKEM",
            "kem",
            "ML-KEM",
            None,
            "bare 'ML-KEM'/'Kyber' has no parameter set in the name — level left empty",
        ),
        ("MLKEM512", "kem", "ML-KEM", 1, "FIPS 203 ML-KEM-512 -> category 1"),
        ("MLKEM768", "kem", "ML-KEM", 3, "FIPS 203 ML-KEM-768 -> category 3"),
        ("MLKEM1024", "kem", "ML-KEM", 5, "FIPS 203 ML-KEM-1024 -> category 5"),
        ("KYBER", "kem", "ML-KEM", None, "round-3 candidate name for ML-KEM (FIPS 203)"),
        ("CRYSTALSKYBER", "kem", "ML-KEM", None, "round-3 candidate name for ML-KEM (FIPS 203)"),
        (
            "MLDSA",
            "signature",
            "ML-DSA",
            None,
            "bare 'ML-DSA'/'Dilithium' has no parameter set in the name — level left empty",
        ),
        ("MLDSA44", "signature", "ML-DSA", 2, "FIPS 204 ML-DSA-44 -> category 2"),
        ("MLDSA65", "signature", "ML-DSA", 3, "FIPS 204 ML-DSA-65 -> category 3"),
        ("MLDSA87", "signature", "ML-DSA", 5, "FIPS 204 ML-DSA-87 -> category 5"),
        ("DILITHIUM", "signature", "ML-DSA", None, "round-3 candidate name for ML-DSA (FIPS 204)"),
        (
            "CRYSTALSDILITHIUM",
            "signature",
            "ML-DSA",
            None,
            "round-3 candidate name for ML-DSA (FIPS 204)",
        ),
        (
            "SLHDSA",
            "signature",
            "SLH-DSA",
            None,
            "bare 'SLH-DSA'/'SPHINCS+' has no parameter set in the name — level left empty",
        ),
        # FIPS 205 Table 2: every 128/192/256 parameter set, s and f alike, is
        # security category 1/3/5.
        *(
            (
                f"SLHDSA{hash_}{bits}{variant}",
                "signature",
                "SLH-DSA",
                category,
                f"FIPS 205 SLH-DSA-{hash_}-{bits}{variant.lower()} -> category {category}",
            )
            for hash_ in ("SHA2", "SHAKE")
            for bits, category in _SLH_DSA_CATEGORY_BY_BITS.items()
            for variant in ("S", "F")
        ),
        # Hybrid TLS groups (IANA TLS Supported Groups 4587-4589): quantum
        # resistance comes from the ML-KEM component, so its category applies.
        (
            "X25519MLKEM768",
            "kem",
            "ML-KEM",
            3,
            "IANA TLS group 4588: X25519 + ML-KEM-768 -> ML-KEM-768's category 3",
        ),
        (
            "SECP256R1MLKEM768",
            "kem",
            "ML-KEM",
            3,
            "IANA TLS group 4587: secp256r1 + ML-KEM-768 -> ML-KEM-768's category 3",
        ),
        (
            "SECP384R1MLKEM1024",
            "kem",
            "ML-KEM",
            5,
            "IANA TLS group 4589: secp384r1 + ML-KEM-1024 -> ML-KEM-1024's category 5",
        ),
        (
            "SPHINCSPLUS",
            "signature",
            "SLH-DSA",
            None,
            "round-3 candidate name for SLH-DSA (FIPS 205)",
        ),
    )
}

# --- Post-quantum: round-3/4 candidates with no NIST-standardized successor
# (as of FIPS 203/204/205) — the registry's `algorithmFamiliesEnum` genuinely
# has no slot for these, so `algorithm_family=None` is correct, not a gap.
_PQC_UNSTANDARDIZED: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=None,
        classical_security_level=None,
        nist_quantum_security_level=None,
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        source="lattice/code-based PQC candidate with no NIST-standardized (FIPS "
        "203/204/205) successor as of this table's writing — presumed quantum-resistant "
        "by design, but no NIST category has been assigned to it",
    )
    for name, primitive in (
        ("FALCON", "signature"),
        ("NTRU", "kem"),
        ("NTRUPRIME", "kem"),
        ("SABER", "kem"),
        ("BIKE", "kem"),
        ("HQC", "kem"),
        ("FRODOKEM", "kem"),
        ("CMCE", "kem"),  # Classic McEliece
    )
}

# --- Algorithms the X3 harness added detection for, 2026-09-26 -------------
#
# A profile that detects an algorithm the registry does not know emits into
# the CBOM with a null `primitive` and a null `algorithmFamily`: the finding
# is there, and a consumer cannot classify it. Adding fifteen profiles without
# these entries would have shipped exactly that, and the gap was invisible
# until the new refs were checked against `lookup`.
#
# `primitive` values are from the CycloneDX 1.7 `algorithmProperties.primitive`
# enum; `algorithm_family` values from the schema's own `algorithmFamiliesEnum`
# (93 entries, vendored in `cyclonedx_registry_data.py`) -- both checked
# against the schema rather than typed from memory. `sha3-224`/`sha3-384` and
# `shake-*` were already missing before this batch; fixed here too.
_X3_ADDITIONS: dict[str, RegistryEntry] = {
    name: RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=bits,
        nist_quantum_security_level=quantum,
        migration_replacement=replacement,
        harvest_now_decrypt_later=harvest,
        source=source,
    )
    for name, primitive, family, bits, quantum, replacement, harvest, source in (
        # Key derivation. Grover halves the margin on the underlying PRF; none
        # of these is a Shor target, and none carries a meaningful "classical
        # security level" of its own because that is the PRF's property.
        ("HKDF", "kdf", "HKDF", None, None, None, False, "RFC 5869"),
        ("PBKDF2", "kdf", "PBKDF2", None, None, None, False, "RFC 8018"),
        ("SCRYPT", "kdf", "scrypt", None, None, None, False, "RFC 7914"),
        ("ARGON2", "kdf", "Argon2", None, None, None, False, "RFC 9106"),
        # Hashes. Digest size is the classical level for collision resistance
        # halved, which the architecture doc records elsewhere; left None
        # rather than restated inconsistently here.
        (
            "MD4",
            "hash",
            "MD4",
            None,
            0,
            "SHA-256",
            False,
            "RFC 1320; collision-broken since 1995 -- practical, not theoretical",
        ),
        (
            "WHIRLPOOL",
            "hash",
            "Whirlpool",
            None,
            None,
            None,
            False,
            "ISO/IEC 10118-3",
        ),
        ("RIPEMD160", "hash", "RIPEMD", None, None, None, False, "ISO/IEC 10118-3"),
        ("SHA3224", "hash", "SHA-3", None, None, None, False, "FIPS 202"),
        ("SHA3256", "hash", "SHA-3", None, None, None, False, "FIPS 202"),
        ("SHA3384", "hash", "SHA-3", None, None, None, False, "FIPS 202"),
        ("SHA3512", "hash", "SHA-3", None, None, None, False, "FIPS 202"),
        # SHAKE is an extensible-output function, which CycloneDX models as
        # its own primitive rather than as a hash.
        ("SHAKE128", "xof", "SHA-3", None, None, None, False, "FIPS 202"),
        ("SHAKE256", "xof", "SHA-3", None, None, None, False, "FIPS 202"),
        # Block ciphers. 64-bit block sizes are the classical weakness (Sweet32)
        # rather than the key length, so they carry a replacement without being
        # marked quantum-broken.
        (
            "CAST5",
            "block-cipher",
            "CAST5",
            128,
            None,
            "AES-256",
            True,
            "RFC 2144; 64-bit block -- Sweet32 applies to long-lived sessions",
        ),
        (
            "IDEA",
            "block-cipher",
            "IDEA",
            128,
            None,
            "AES-256",
            True,
            "RFC 3058; 64-bit block -- Sweet32 applies to long-lived sessions",
        ),
        ("SEED", "block-cipher", "SEED", 128, None, None, True, "RFC 4269"),
        ("ARIA", "block-cipher", "ARIA", None, None, None, True, "RFC 5794"),
        ("TWOFISH", "block-cipher", "Twofish", None, None, None, True, "Twofish paper (1998)"),
        ("SM4", "block-cipher", "SM4", 128, None, None, True, "RFC 8998"),
    )
}

_REGISTRY: dict[str, RegistryEntry] = {
    **_ASYMMETRIC_BROKEN,
    **_CLASSICALLY_WEAK,
    **_SYMMETRIC,
    **_HASHES,
    **_HASH_AND_MAC_FAMILY_ONLY,
    **_X1_ASYMMETRIC,
    **_PQC_STANDARDIZED,
    **_PQC_UNSTANDARDIZED,
    **_X3_ADDITIONS,
}

# Backfill OIDs from x1's already-verified DetectionProfiles, matched by name
# — never re-derives an OID x1 already owns.
_OID_OVERRIDES: dict[str, str | None] = {
    "RSA": _x1_oid("rsa"),
    "RSAPSS": _x1_oid("rsa-pss"),
    "RSAOAEP": _x1_oid("rsa-oaep"),
    "AES256": _x1_oid("aes-256-gcm"),
    "AES256GCM": _x1_oid("aes-256-gcm"),
    "CHACHA20POLY1305": _x1_oid("chacha20-poly1305"),  # None — x1's own profile has no OID either
    "SHA1": _x1_oid("sha-1"),
    "SHA256": _x1_oid("sha-256"),
    "SHA384": _x1_oid("sha-384"),
    "SHA512": _x1_oid("sha-512"),
    "MLKEM512": _x1_oid("ml-kem-512"),
    "MLKEM768": _x1_oid("ml-kem-768"),
    "MLKEM1024": _x1_oid("ml-kem-1024"),
    "MLDSA44": _x1_oid("ml-dsa-44"),
    "MLDSA65": _x1_oid("ml-dsa-65"),
    "MLDSA87": _x1_oid("ml-dsa-87"),
    "SLHDSASHA2128S": _x1_oid("slh-dsa-sha2-128s"),
    "CURVE25519": _x1_oid("curve25519"),
    "ED25519": _x1_oid("ed25519"),
    "SECP256R1": _x1_oid("secp256r1"),
    "SECP384R1": _x1_oid("secp384r1"),
    "SECP256K1": _x1_oid("secp256k1"),
    "SECP521R1": _x1_oid("secp521r1"),
    "X448": _x1_oid("x448"),
    "ED448": _x1_oid("ed448"),
    "MODPGROUP14": _x1_oid("modp-group-14"),
    "MODPGROUP16": _x1_oid("modp-group-16"),
}


def _normalize(name: str) -> str:
    """Case/hyphen/space/dot/slash-insensitive lookup key — `"SHA-256"`,
    `"SHA256"`, and `"sha 256"` must all reach the same entry, matching how
    JCA/BCL algorithm-name strings vary in punctuation for the same
    algorithm without this project's resolvers normalizing them upstream."""
    return "".join(ch for ch in name.upper() if ch.isalnum())


def lookup(name: str) -> RegistryEntry | None:
    """Returns `None` for a name with no table entry — never guesses a
    classification for an algorithm this table doesn't recognize."""
    return _REGISTRY.get(_normalize(name))


def oid_for(name: str) -> str | None:
    """A real OID reused from `x1`'s already-verified `DetectionProfile`
    data, when this table's entry for `name` has one — `None` otherwise
    (never invented, never re-derived)."""
    return _OID_OVERRIDES.get(_normalize(name))
