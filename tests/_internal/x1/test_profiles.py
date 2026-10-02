"""Verifies the 10 starter profiles' constants against independent
mathematical checks — primality, curve-equation membership, safe-prime
structure — rather than trusting the transcription. These are exactly the
checks that were actually run (manually) while writing profiles.py; they're
captured here as permanent regression tests so a future edit to a constant
can't silently reintroduce a transcription error.
"""

from __future__ import annotations

import random

from cbom_binary_scanner._internal.x1.derivations import SHA1_INITIAL_HASH
from cbom_binary_scanner._internal.x1.profiles import (
    ALL_PROFILES,
    CHACHA20_POLY1305,
    CURVE448_PRIME,
    CURVE25519_PRIME,
    DH_MODP_GROUP14_PRIME,
    DH_MODP_GROUP16_PRIME,
    ED448_D,
    ML_DSA_44,
    ML_DSA_65_Q,
    ML_DSA_65_ZETA,
    ML_DSA_87,
    ML_KEM_512,
    ML_KEM_768_Q,
    ML_KEM_768_QINV,
    ML_KEM_768_R,
    ML_KEM_1024,
    SALSA_CHACHA_CORE,
    SECP256K1_PRIME,
    SECP256R1_B,
    SECP256R1_PRIME,
    SECP384R1_PRIME,
    SECP521R1_PRIME,
    SHA_1,
    SHA_384,
    SHA_512,
    SLH_DSA_SHA2_128S,
    X448_A24,
)

# Widely-published NIST P-256 generator point (FIPS 186-4 Appendix D.1.2.3),
# used only to confirm SECP256R1_B satisfies the curve equation — not
# re-transcribed as "the" source of truth for b itself.
_P256_GENERATOR_X = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
_P256_GENERATOR_Y = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)


def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 1)  # noqa: S311 -- Miller-Rabin witness, not a security use
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def test_curve25519_prime_is_prime() -> None:
    assert _is_probable_prime(CURVE25519_PRIME)
    assert CURVE25519_PRIME.bit_length() == 255


def test_secp256r1_prime_is_prime_and_correct_bit_length() -> None:
    assert _is_probable_prime(SECP256R1_PRIME)
    assert SECP256R1_PRIME.bit_length() == 256


def test_secp256r1_b_satisfies_the_curve_equation_at_the_generator_point() -> None:
    """y^2 = x^3 - 3x + b (mod p) — confirms b is consistent with the
    published generator point, not just independently transcribed."""
    lhs = (_P256_GENERATOR_Y * _P256_GENERATOR_Y) % SECP256R1_PRIME
    rhs = (_P256_GENERATOR_X**3 - 3 * _P256_GENERATOR_X + SECP256R1_B) % SECP256R1_PRIME
    assert lhs == rhs


def test_secp384r1_prime_is_prime_and_correct_bit_length() -> None:
    assert _is_probable_prime(SECP384R1_PRIME)
    assert SECP384R1_PRIME.bit_length() == 384


def test_secp256k1_prime_is_prime_and_correct_bit_length() -> None:
    assert _is_probable_prime(SECP256K1_PRIME)
    assert SECP256K1_PRIME.bit_length() == 256


def test_dh_group14_prime_is_prime_with_safe_prime_structure() -> None:
    """RFC 3526 MODP groups are safe primes: p = 2q + 1 with q also prime.
    Both holding is a strong integrity check on the 2048-bit transcription —
    a random 2048-bit odd number has a vanishingly small chance of both it
    and (p-1)/2 being prime by coincidence."""
    assert DH_MODP_GROUP14_PRIME.bit_length() == 2048
    assert _is_probable_prime(DH_MODP_GROUP14_PRIME)
    q = (DH_MODP_GROUP14_PRIME - 1) // 2
    assert _is_probable_prime(q)


def test_ml_kem_768_q_is_prime() -> None:
    assert _is_probable_prime(ML_KEM_768_Q)
    assert ML_KEM_768_Q == 3329


def test_ml_kem_768_qinv_and_r_are_correctly_derived() -> None:
    assert (ML_KEM_768_Q * ML_KEM_768_QINV) % 65536 == 1
    assert ML_KEM_768_QINV == 62209  # matches pqcrystals-kyber reference QINV
    assert ML_KEM_768_R == 2285  # matches pqcrystals-kyber reference MONT


def test_ml_dsa_65_q_matches_fips_204_formula() -> None:
    assert ML_DSA_65_Q == 2**23 - 2**13 + 1
    assert _is_probable_prime(ML_DSA_65_Q)


def test_ml_dsa_65_zeta_is_a_primitive_512th_root_of_unity() -> None:
    assert pow(ML_DSA_65_ZETA, 256, ML_DSA_65_Q) == ML_DSA_65_Q - 1
    assert pow(ML_DSA_65_ZETA, 512, ML_DSA_65_Q) == 1


def test_all_profiles_have_unique_registry_refs() -> None:
    refs = [p.registry_ref for p in ALL_PROFILES]
    assert len(refs) == len(set(refs))


def test_all_profiles_cite_at_least_one_source() -> None:
    for profile in ALL_PROFILES:
        assert len(profile.sources) >= 1, f"{profile.registry_ref} has no cited source"


def test_every_profile_carries_at_least_one_thing_to_detect_it_by() -> None:
    """A profile no scanner can ever fire on is dead weight that still reads
    as coverage.

    Originally written as "an OID or a symbol", which was the whole set of
    detectable signals at the time. It is not any more: the `ml-kem` and
    `ml-dsa` family profiles carry an NTT zeta table and nothing else, on
    purpose — every real symbol and OID in those schemes names a specific
    parameter set, while the table is shared by all three and so may not
    claim one. Widened to the actual question rather than relaxed: a marker
    or a big-integer constant is a detection route too, and N3/N3b are the
    tiers that use them.
    """
    for profile in ALL_PROFILES:
        detectable = (
            profile.oids
            or profile.symbols
            or profile.fixed_byte_markers
            or profile.big_integer_constants
        )
        assert detectable, (
            f"{profile.registry_ref} has no OID, symbol, byte marker or constant — "
            "nothing to detect it by"
        )


def test_every_modulus_flagged_constant_is_actually_prime() -> None:
    for profile in ALL_PROFILES:
        for constant in profile.big_integer_constants:
            if constant.is_modulus:
                label = f"{profile.registry_ref}.{constant.name}"
                assert _is_probable_prime(constant.value), (
                    f"{label} is flagged as a modulus but isn't prime"
                )


# --- Phase 3 (gap-closure roadmap): X1 breadth expansion ------------------


def test_secp521r1_prime_is_a_mersenne_prime_of_the_right_bit_length() -> None:
    assert SECP521R1_PRIME == 2**521 - 1
    assert SECP521R1_PRIME.bit_length() == 521
    # covered generically by test_every_modulus_flagged_constant_is_actually_prime
    # too, but a Mersenne-prime identity check is a stronger, more specific
    # regression guard than primality alone.


def test_curve448_prime_matches_rfc_7748_formula() -> None:
    assert CURVE448_PRIME == 2**448 - 2**224 - 1
    assert CURVE448_PRIME.bit_length() == 448


def test_x448_a24_matches_rfc_7748_section_5_constant() -> None:
    assert X448_A24 == 39081


def test_ed448_d_is_minus_39081_mod_p() -> None:
    """RFC 8032 §5.2: d = -39081 mod p — the same 39081 magnitude as X448's
    a24, by the RFC's birational-equivalence construction between the
    Montgomery and Edwards forms of the same underlying curve."""
    assert (CURVE448_PRIME - ED448_D) % CURVE448_PRIME == 39081


def test_dh_group16_prime_is_prime_with_safe_prime_structure_and_right_bit_length() -> None:
    assert DH_MODP_GROUP16_PRIME.bit_length() == 4096
    assert _is_probable_prime(DH_MODP_GROUP16_PRIME)
    q = (DH_MODP_GROUP16_PRIME - 1) // 2
    assert _is_probable_prime(q)


def test_dh_group16_prime_matches_openssls_own_closed_form_construction() -> None:
    """OpenSSL's crypto/bn/bn_dh.c cites this prime as
    2^4096 - 2^4032 - 1 + 2^64 * (floor(2^3966 * pi) + 240904) — an
    independent, from-scratch recomputation (own Chudnovsky-algorithm pi,
    not any library's pi constant) must land on the exact same integer the
    hand-transcribed hex in profiles.py encodes."""
    from decimal import Decimal, getcontext

    def compute_pi(extra_digits: int) -> Decimal:
        getcontext().prec = extra_digits
        c = 426880 * Decimal(10005).sqrt()
        m = Decimal(1)
        ell = Decimal(13591409)
        x = Decimal(1)
        k = Decimal(6)
        s = ell
        for i in range(1, 300):
            m = (m * (k**3 - 16 * k)) / (Decimal(i) ** 3)
            ell += 545140134
            x *= -262537412640768000
            s += (m * ell) / x
            k += 12
        return c / s

    getcontext().prec = 1300
    pi_value = compute_pi(1300)
    term = int(Decimal(2) ** 3966 * pi_value)
    recomputed = 2**4096 - 2**4032 - 1 + (2**64) * (term + 240904)
    assert recomputed == DH_MODP_GROUP16_PRIME


def test_salsa_chacha_sigma_is_primitive_level_not_chacha20_poly1305() -> None:
    """Salsa20 shares the block constant and neither cipher's constants say
    anything about Poly1305, so the AEAD profile carries none (W5)."""
    assert CHACHA20_POLY1305.fixed_byte_markers == ()
    markers = {m.name: m.value for m in SALSA_CHACHA_CORE.fixed_byte_markers}
    assert markers["spec_sigma"] == b"expand 32-byte k"
    assert markers["spec_tau"] == b"expand 16-byte k"


def test_sha1_profile_marker_matches_the_derivations_module_constant() -> None:
    assert SHA_1.fixed_byte_markers[0].value == SHA1_INITIAL_HASH


def test_sha384_and_sha512_profiles_use_distinct_initial_hash_markers() -> None:
    assert SHA_384.fixed_byte_markers[0].value != SHA_512.fixed_byte_markers[0].value


def test_ml_kem_512_and_1024_reuse_ml_kem_768s_verified_scalars() -> None:
    """FIPS 203's q/qinv/R are shared across every ML-KEM parameter set —
    a real math fact, not a shortcut, but still worth a regression test so
    an accidental future divergence (e.g. a copy-paste typo introducing a
    different q for one parameter set) is caught immediately."""
    for profile in (ML_KEM_512, ML_KEM_1024):
        constants = {c.name: c.value for c in profile.big_integer_constants}
        assert constants["q"] == ML_KEM_768_Q
        assert constants["qinv_mod_2_16"] == ML_KEM_768_QINV
        assert constants["r_mod_q"] == ML_KEM_768_R


def test_ml_dsa_44_and_87_reuse_ml_dsa_65s_verified_scalars() -> None:
    for profile in (ML_DSA_44, ML_DSA_87):
        constants = {c.name: c.value for c in profile.big_integer_constants}
        assert constants["q"] == ML_DSA_65_Q
        assert constants["zeta"] == ML_DSA_65_ZETA


def test_new_profiles_have_distinct_oids_from_their_related_existing_profile() -> None:
    """RSA-PSS/RSA-OAEP must not accidentally share plain RSA's OID; the new
    ML-KEM/ML-DSA parameter sets must not accidentally share 768/65's."""
    by_ref = {p.registry_ref: p for p in ALL_PROFILES}
    assert by_ref["rsa-pss"].oids != by_ref["rsa"].oids
    assert by_ref["rsa-oaep"].oids != by_ref["rsa"].oids
    assert by_ref["ml-kem-512"].oids != by_ref["ml-kem-768"].oids
    assert by_ref["ml-kem-1024"].oids != by_ref["ml-kem-768"].oids
    assert by_ref["ml-dsa-44"].oids != by_ref["ml-dsa-65"].oids
    assert by_ref["ml-dsa-87"].oids != by_ref["ml-dsa-65"].oids


def test_slh_dsa_has_no_big_integer_constants() -> None:
    """Hash-based signature scheme, no field prime to cite — an empty tuple
    here is the correct, precedented shape (RSA's profile already
    establishes it), not a gap."""
    assert SLH_DSA_SHA2_128S.big_integer_constants == ()


def test_slh_dsa_oid_is_distinct_from_every_ml_dsa_oid() -> None:
    by_ref = {p.registry_ref: p for p in ALL_PROFILES}
    slh_dsa_oids = set(by_ref["slh-dsa-sha2-128s"].oids)
    for ref in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        assert slh_dsa_oids.isdisjoint(by_ref[ref].oids)


def test_profile_oids_agree_with_objects_txt_on_the_parameter_set() -> None:
    # A profile once claimed 2.16.840.1.101.3.4.3.22 for SLH-DSA-SHA2-256s;
    # objects.txt names it id-slh-dsa-sha2-192s, so real 192s findings were
    # reported as 256s. Family-vs-mode aliases (rc2 / RC2-CBC, secp256r1 /
    # prime256v1) are legitimate; disagreeing parameter numbers are not.
    import re

    from cbom_binary_scanner._internal.x1.identity_generated import ALL_OIDS

    by_oid = {entry.oid: entry for entry in ALL_OIDS}

    def numbers(name: str | None) -> set[str]:
        return set(re.findall(r"\d+", name or ""))

    for profile in ALL_PROFILES:
        mine = numbers(profile.registry_ref)
        for oid in profile.oids:
            entry = by_oid.get(oid)
            if entry is None or not mine:
                continue
            for published in (entry.short_name, entry.long_name):
                theirs = numbers(published)
                assert not theirs or theirs == mine, (profile.registry_ref, oid, published)
