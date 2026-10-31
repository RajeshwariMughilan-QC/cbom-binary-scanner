"""Finite-field DH groups and Twofish profiles (W5, dossier 0012).

Separate from `profiles.py`; scanners combine `GROUP_PROFILES` with `ALL_PROFILES`.

- A DH prime identifies the group (`ffdhe2048`, `modp-group-15`), not the
  protocol (IKE, TLS and SSH all use MODP-2048).
- Each prime p and q = (p - 1) / 2 are matched independently; g = 2 is too
  small to scan.
- Only whole values are matched: MODP primes share a long pi prefix.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.group_constants_generated import (
    DH_GROUP_PRIMES,
    TWOFISH_MDS0_LE,
    TWOFISH_MDS1_LE,
    TWOFISH_MDS2_LE,
    TWOFISH_MDS3_LE,
    TWOFISH_Q0,
    TWOFISH_Q1,
)
from cbom_binary_scanner._internal.x1.schema import (
    BigIntegerConstant,
    DetectionProfile,
    FixedByteMarker,
    QuantumRisk,
)

DH_GROUP_FAMILY = "finite-field-diffie-hellman"  # as profiles.DH_MODP_GROUP14

# Hand-authored in `profiles.py` before this module existed, with p only (same value;
# asserted equal in tests/_internal/x1/test_group_constants.py). Here they gain q alone.
_ALREADY_PROFILED = frozenset({"modp-group-14", "modp-group-16"})


def _dh_profile(name: str, title: str, rfc: str, prime: int) -> DetectionProfile:
    return DetectionProfile(
        registry_ref=name,
        family=DH_GROUP_FAMILY,
        quantum_risk=QuantumRisk.BROKEN,  # discrete log: Shor
        symbols=(),
        oids=(),
        big_integer_constants=(
            *(
                ()
                if name in _ALREADY_PROFILED
                else (BigIntegerConstant("p", prime, is_modulus=True),)
            ),
            BigIntegerConstant("q", (prime - 1) // 2),
        ),
        fixed_byte_markers=(),
        sources=(
            f"{title}: prime parsed from the vendored {rfc}, equal to its closed form; "
            "scripts/generate_group_constants.py",
        ),
    )


DH_GROUP_PROFILES: tuple[DetectionProfile, ...] = tuple(
    _dh_profile(name, title, rfc, prime) for name, (title, rfc, prime) in DH_GROUP_PRIMES.items()
)

TWOFISH = DetectionProfile(
    registry_ref="twofish",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,  # 128-bit block, 128-256-bit key; Grover only
    symbols=(),
    oids=(),
    big_integer_constants=(),
    # q0/q1 raw (Go, Bouncy Castle, libgcrypt) and the q-composed MDS columns
    # (reference code, libtomcrypt, Botan, Crypto++). The RS matrix is 32 bytes of
    # mostly small values and is not used as a marker.
    fixed_byte_markers=(
        FixedByteMarker("q0", TWOFISH_Q0),
        FixedByteMarker("q1", TWOFISH_Q1),
        FixedByteMarker("mds0", TWOFISH_MDS0_LE),
        FixedByteMarker("mds1", TWOFISH_MDS1_LE),
        FixedByteMarker("mds2", TWOFISH_MDS2_LE),
        FixedByteMarker("mds3", TWOFISH_MDS3_LE),
    ),
    sources=(
        "q0/q1 derived from the Twofish paper's t0..t3 (section 4.3.5) and equal to Go "
        "x/crypto and Bouncy Castle; MDS over GF(2^8)/0x169; KAT in test_group_constants.py",
    ),
)

GROUP_PROFILES: tuple[DetectionProfile, ...] = (*DH_GROUP_PROFILES, TWOFISH)
