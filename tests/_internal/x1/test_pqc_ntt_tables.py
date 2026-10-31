"""ML-KEM and ML-DSA NTT zeta table tests.

1. Behaviour: an NTT built on each table must round-trip and satisfy
   `NTT(a*b) == NTT(a) x NTT(b)` against a schoolbook negacyclic multiply.
   A wrong or misordered entry breaks both.
2. Storage form, measured on real binaries: ML-KEM stores plain residues,
   ML-DSA Montgomery residues; neither uses the reference code's signed form.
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
    """Cooley-Tukey negacyclic NTT.

    `stop_at` is where the butterflies stop: 2 for ML-KEM (incomplete), 1 for ML-DSA.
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
    """Schoolbook multiply in Z_q[X]/(X^256+1), the reference answer."""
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
    """ML-KEM's zeta is a primitive 256th root of unity (zeta^128 == -1)."""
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
    """The ML-KEM table gives a transform that matches schoolbook multiplication."""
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
    """ML-DSA zetas with the Montgomery factor removed."""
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
    """The ML-DSA table gives a transform that matches schoolbook multiplication."""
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
    """ML-KEM ships plain residues: Montgomery form is in 0 corpus artifacts, plain in 17."""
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
    """ML-DSA ships unsigned Montgomery residues."""
    zetas = _u32_le(compute_ml_dsa_ntt_zetas())
    montgomery = (1 << 32) % ML_DSA_Q
    assert zetas[1] == pow(ML_DSA_ZETA, 128, ML_DSA_Q) * montgomery % ML_DSA_Q
    # Unsigned, not the `int32_t` the reference declares: no entry may have
    # been written through a two's-complement negative.
    assert all(0 <= z < ML_DSA_Q for z in zetas)


# -- the over-specification guard -------------------------------------------


@pytest.mark.parametrize("scheme", ["ml-kem", "ml-dsa"])
def test_the_zeta_table_hangs_off_a_family_profile_only(scheme: str) -> None:
    """The zeta table is on the family profile only (same for every parameter set)."""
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
    """Both tables appear in real BoringSSL builds (all 16 configs)."""
    hits = scan_constants(_CORPUS_BORINGSSL.read_bytes())
    assert any(h.registry_ref == scheme and h.marker_name == "ntt_zetas" for h in hits)


@pytest.mark.skipif(
    not _OPENSSL_3_5_8.exists(),
    reason="the purpose-built OpenSSL 3.5.8 PQC fixture is not present",
)
@pytest.mark.parametrize("scheme", ["ml-kem", "ml-dsa"])
def test_the_tables_are_found_in_real_openssl_with_pqc_support(scheme: str) -> None:
    """Both tables appear in OpenSSL 3.5.8 (the corpus OpenSSL 3.3.2 has no PQC)."""
    hits = scan_constants(_OPENSSL_3_5_8.read_bytes())
    assert any(h.registry_ref == scheme and h.marker_name == "ntt_zetas" for h in hits)
