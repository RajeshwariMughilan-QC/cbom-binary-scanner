"""Gates on the ML-KEM and ML-DSA NTT zeta tables (`x1/derivations.py`).

These tables were deferred for several phases because generating one
correctly "requires matching the reference implementation's exact
convention" and nobody had cross-validated it. The verification here does
not read the reference source at all — it does the two things that are
stronger than reading it:

1. **A behavioural check.** The table is fed into a complete NTT written
   here, and the transform is required to round-trip and to satisfy the
   convolution identity `NTT(a*b) == NTT(a) x NTT(b)` against a schoolbook
   negacyclic multiply computed independently. A single wrong entry, or the
   right entries in the wrong order, breaks both. This is the same standard
   MD5's T-table and Keccak's round constants were held to: drive the real
   algorithm with the constant and check the answer.

2. **A convention regression.** The storage form was established by
   measuring real binaries, and the two schemes disagree — ML-KEM stores
   plain residues, ML-DSA Montgomery ones, and neither stores the signed
   form its reference C source declares. That measurement is pinned below,
   because it is the part that no amount of re-reading FIPS 203/204 would
   have produced.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.constants import scan_constants
from cbom_binary_scanner._internal.x1.derivations import (
    ML_DSA_Q,
    ML_DSA_ZETA,
    ML_KEM_Q,
    ML_KEM_ZETA,
    compute_ml_dsa_ntt_zetas,
    compute_ml_kem_ntt_zetas,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

_N = 256


def _u16_le(blob: bytes) -> list[int]:
    return [int.from_bytes(blob[i : i + 2], "little") for i in range(0, len(blob), 2)]


def _u32_le(blob: bytes) -> list[int]:
    return [int.from_bytes(blob[i : i + 4], "little") for i in range(0, len(blob), 4)]


def _ntt(poly: list[int], zetas: list[int], q: int, *, stop_at: int) -> list[int]:
    """Cooley-Tukey negacyclic NTT, written from the transform's definition.

    `stop_at` is the layer width the butterfly network stops at: ML-KEM's
    transform is *incomplete*, halting at degree-1 pairs (2), while ML-DSA's
    runs all the way down (1). That difference is the only structural
    distinction between the two schemes' transforms.
    """
    r = list(poly)
    k = 1
    length = _N // 2
    while length >= stop_at:
        for start in range(0, _N, 2 * length):
            zeta = zetas[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * r[j + length] % q
                r[j + length] = (r[j] - t) % q
                r[j] = (r[j] + t) % q
        length //= 2
    return r


def _inverse_ntt(poly: list[int], zetas: list[int], q: int, *, stop_at: int) -> list[int]:
    """Gentleman-Sande inverse, unwinding `_ntt` layer by layer."""
    r = list(poly)
    k = _N // stop_at - 1
    length = stop_at
    while length <= _N // 2:
        for start in range(0, _N, 2 * length):
            zeta = zetas[k]
            k -= 1
            for j in range(start, start + length):
                t = r[j]
                r[j] = (t + r[j + length]) % q
                r[j + length] = zeta * (r[j + length] - t) % q
        length *= 2
    scale = pow(_N // stop_at, -1, q)
    return [value * scale % q for value in r]


def _negacyclic_multiply(a: list[int], b: list[int], q: int) -> list[int]:
    """Schoolbook multiply in Z_q[X]/(X^256+1) — the ring the NTT exists to
    speed up. Deliberately the slow, obviously-correct version: it is the
    independent answer the transform is checked against."""
    out = [0] * _N
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            k = i + j
            if k < _N:
                out[k] = (out[k] + ai * bj) % q
            else:
                out[k - _N] = (out[k - _N] - ai * bj) % q
    return out


# -- ML-KEM (FIPS 203) -------------------------------------------------------


def test_ml_kem_table_is_the_right_size_and_in_range() -> None:
    zetas = _u16_le(compute_ml_kem_ntt_zetas())
    assert len(zetas) == 128
    assert all(0 <= z < ML_KEM_Q for z in zetas)


def test_ml_kem_zeta_is_a_primitive_256th_root_of_unity() -> None:
    """The property that makes the negacyclic transform exist at all:
    zeta^128 == -1, so X^256+1 splits the way FIPS 203 requires."""
    assert pow(ML_KEM_ZETA, 128, ML_KEM_Q) == ML_KEM_Q - 1
    assert pow(ML_KEM_ZETA, 256, ML_KEM_Q) == 1


def test_ml_kem_ntt_round_trips() -> None:
    zetas = _u16_le(compute_ml_kem_ntt_zetas())
    rng = random.Random(20260925)  # noqa: S311 -- polynomial test vectors, not key material
    poly = [rng.randrange(ML_KEM_Q) for _ in range(_N)]
    forward = _ntt(poly, zetas, ML_KEM_Q, stop_at=2)
    assert forward != poly  # a table of ones would round-trip too
    assert _inverse_ntt(forward, zetas, ML_KEM_Q, stop_at=2) == poly


def test_ml_kem_table_drives_the_transform_it_is_named_after() -> None:
    """The real check: the transform built on this table must agree with a
    schoolbook negacyclic multiply. ML-KEM's NTT is incomplete, so the
    pointwise step multiplies degree-1 pairs modulo X^2 - zeta^(2brv(i)+1),
    which is where a mis-ordered table shows up."""
    zetas = _u16_le(compute_ml_kem_ntt_zetas())
    rng = random.Random(7)  # noqa: S311 -- polynomial test vectors, not key material
    a = [rng.randrange(ML_KEM_Q) for _ in range(_N)]
    b = [rng.randrange(ML_KEM_Q) for _ in range(_N)]

    fa = _ntt(a, zetas, ML_KEM_Q, stop_at=2)
    fb = _ntt(b, zetas, ML_KEM_Q, stop_at=2)
    product = [0] * _N
    # X^256+1 splits into 128 quadratics X^2 -/+ zeta^brv7(64+i), handled four
    # coefficients at a time: the pair at 4i uses +zeta and the pair at 4i+2
    # its negation. Reading the table from index 64 is the part a wrong
    # ordering would break, which is why this is the check that matters.
    for i in range(64):
        zeta = zetas[64 + i]
        for offset, gamma in ((0, zeta), (2, (ML_KEM_Q - zeta) % ML_KEM_Q)):
            base = 4 * i + offset
            a0, a1 = fa[base], fa[base + 1]
            b0, b1 = fb[base], fb[base + 1]
            product[base] = (a0 * b0 + a1 * b1 % ML_KEM_Q * gamma) % ML_KEM_Q
            product[base + 1] = (a0 * b1 + a1 * b0) % ML_KEM_Q

    assert _inverse_ntt(product, zetas, ML_KEM_Q, stop_at=2) == _negacyclic_multiply(a, b, ML_KEM_Q)


# -- ML-DSA (FIPS 204) -------------------------------------------------------


def _ml_dsa_plain_zetas() -> list[int]:
    """The shipped table is Montgomery-form; the transform below is plain
    arithmetic, so the Montgomery factor is divided back out here. Doing it
    in the test rather than shipping both forms keeps one table in the
    profile — the one that actually appears in binaries."""
    r_inverse = pow((1 << 32) % ML_DSA_Q, -1, ML_DSA_Q)
    return [z * r_inverse % ML_DSA_Q for z in _u32_le(compute_ml_dsa_ntt_zetas())]


def test_ml_dsa_table_is_the_right_size_and_in_range() -> None:
    zetas = _u32_le(compute_ml_dsa_ntt_zetas())
    assert len(zetas) == 256
    assert all(0 <= z < ML_DSA_Q for z in zetas)


def test_ml_dsa_zeta_is_a_primitive_512th_root_of_unity() -> None:
    assert pow(ML_DSA_ZETA, 256, ML_DSA_Q) == ML_DSA_Q - 1
    assert pow(ML_DSA_ZETA, 512, ML_DSA_Q) == 1


def test_ml_dsa_ntt_round_trips() -> None:
    zetas = _ml_dsa_plain_zetas()
    rng = random.Random(20260925)  # noqa: S311 -- polynomial test vectors, not key material
    poly = [rng.randrange(ML_DSA_Q) for _ in range(_N)]
    forward = _ntt(poly, zetas, ML_DSA_Q, stop_at=1)
    assert forward != poly
    assert _inverse_ntt(forward, zetas, ML_DSA_Q, stop_at=1) == poly


def test_ml_dsa_table_drives_the_transform_it_is_named_after() -> None:
    """ML-DSA's NTT is complete, so the pointwise step is a plain coefficient
    product — and the convolution identity holds directly."""
    zetas = _ml_dsa_plain_zetas()
    rng = random.Random(11)  # noqa: S311 -- polynomial test vectors, not key material
    a = [rng.randrange(ML_DSA_Q) for _ in range(_N)]
    b = [rng.randrange(ML_DSA_Q) for _ in range(_N)]

    fa = _ntt(a, zetas, ML_DSA_Q, stop_at=1)
    fb = _ntt(b, zetas, ML_DSA_Q, stop_at=1)
    product = [x * y % ML_DSA_Q for x, y in zip(fa, fb, strict=True)]

    assert _inverse_ntt(product, zetas, ML_DSA_Q, stop_at=1) == _negacyclic_multiply(a, b, ML_DSA_Q)


# -- the measured storage conventions ---------------------------------------


def test_ml_kem_ships_plain_residues_not_the_reference_montgomery_form() -> None:
    """Pins the measurement. pqcrystals' `zetas[]` is declared `int16_t` and
    holds Montgomery residues; that form appears in **zero** corpus
    artifacts, while the plain form appears in 17. Shipping what the source
    declares rather than what compilers emit would have produced a perfectly
    correct constant that never matches anything."""
    shipped = compute_ml_kem_ntt_zetas()
    montgomery = (1 << 16) % ML_KEM_Q
    reference_form = b"".join(
        (lambda v: (v - ML_KEM_Q if v > ML_KEM_Q // 2 else v).to_bytes(2, "little", signed=True))(
            pow(ML_KEM_ZETA, int(format(i, "07b")[::-1], 2), ML_KEM_Q) * montgomery % ML_KEM_Q
        )
        for i in range(128)
    )
    assert shipped != reference_form


def test_ml_dsa_ships_unsigned_montgomery_residues() -> None:
    """The mirror case, and the reason the two are tested separately: ML-DSA
    *does* store Montgomery form, so a single convention applied to both
    schemes would have matched neither."""
    zetas = _u32_le(compute_ml_dsa_ntt_zetas())
    montgomery = (1 << 32) % ML_DSA_Q
    assert zetas[1] == pow(ML_DSA_ZETA, 128, ML_DSA_Q) * montgomery % ML_DSA_Q
    # Unsigned, not the `int32_t` the reference declares: no entry may have
    # been written through a two's-complement negative.
    assert all(0 <= z < ML_DSA_Q for z in zetas)


# -- the over-specification guard -------------------------------------------


@pytest.mark.parametrize("scheme", ["ml-kem", "ml-dsa"])
def test_the_zeta_table_hangs_off_a_family_profile_only(scheme: str) -> None:
    """FIPS 203 and 204 each define one ring per *scheme*, so the table is
    byte-identical across every parameter set and cannot name one. Attaching
    it to a sized profile would repeat the mis-attribution already corrected
    once, when the AES S-box was found claiming `aes-256-gcm`."""
    family = next(p for p in ALL_PROFILES if p.registry_ref == scheme)
    assert [m.name for m in family.fixed_byte_markers] == ["ntt_zetas"]

    sized = [
        p
        for p in ALL_PROFILES
        if p.registry_ref.startswith(scheme + "-") and p.registry_ref != scheme
    ]
    assert len(sized) == 3, [p.registry_ref for p in sized]
    for profile in sized:
        assert profile.fixed_byte_markers == (), profile.registry_ref
        # The sized profiles must still be able to distinguish themselves —
        # the family marker replaces nothing.
        assert profile.oids, profile.registry_ref


def test_the_two_schemes_do_not_share_a_table() -> None:
    assert compute_ml_kem_ntt_zetas() != compute_ml_dsa_ntt_zetas()


# -- real binaries -----------------------------------------------------------

_CORPUS_BORINGSSL = (
    Path(__file__).resolve().parents[3]
    / "corpus"
    / "build"
    / "boringssl"
    / "gcc-O2"
    / "libcrypto.a"
)
_OPENSSL_3_5_8 = (
    Path(__file__).resolve().parents[3]
    / "tests"
    / "fixtures"
    / "native"
    / "libcrypto_openssl_3_5_8_x86_64.a"
)


@pytest.mark.skipif(
    not _CORPUS_BORINGSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
@pytest.mark.parametrize("scheme", ["ml-kem", "ml-dsa"])
def test_the_tables_are_found_in_real_boringssl(scheme: str) -> None:
    """The second gate every profile constant faces: a mathematically
    perfect table no compiler emits is a false negative wearing a clean
    scan. Both tables were confirmed across all 16 BoringSSL build configs —
    every compiler and optimisation level, stripped included — before they
    were added."""
    hits = scan_constants(_CORPUS_BORINGSSL.read_bytes())
    assert any(h.registry_ref == scheme and h.marker_name == "ntt_zetas" for h in hits)


@pytest.mark.skipif(
    not _OPENSSL_3_5_8.exists(),
    reason="the purpose-built OpenSSL 3.5.8 PQC fixture is not present",
)
@pytest.mark.parametrize("scheme", ["ml-kem", "ml-dsa"])
def test_the_tables_are_found_in_real_openssl_with_pqc_support(scheme: str) -> None:
    """A second, independent implementation. The main corpus pins OpenSSL
    3.3.2, which predates its PQC support entirely — the same gap the
    SLH-DSA OID needed this fixture to close."""
    hits = scan_constants(_OPENSSL_3_5_8.read_bytes())
    assert any(h.registry_ref == scheme and h.marker_name == "ntt_zetas" for h in hits)
