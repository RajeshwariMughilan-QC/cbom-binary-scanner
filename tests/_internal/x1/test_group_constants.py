"""Known-answer and structural tests for `x1/group_constants_generated.py` (dossier 0012).

DH groups: every prime is a safe prime whose generator 2 lies in the order-q subgroup,
equals the RFC's closed form, matches OpenSSL's own named group where OpenSSL still has
one, and matches the two primes `profiles.py` carried before. Twofish: a complete
cipher built only from the generated tables reproduces Go's and Bouncy Castle's vectors,
parsed out of the vendored test files.
"""

from __future__ import annotations

import importlib.util
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.native.bignum_scanner import scan_bignum_constants
from cbom_binary_scanner._internal.native.constants import scan_constants
from cbom_binary_scanner._internal.x1 import group_constants_generated as g
from cbom_binary_scanner._internal.x1.group_profiles import GROUP_PROFILES
from cbom_binary_scanner._internal.x1.profiles import (
    ALL_PROFILES,
    DH_MODP_GROUP14_PRIME,
    DH_MODP_GROUP16_PRIME,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
_TWOFISH = REPO_ROOT / "vendor" / "twofish-reference" / "2026-10-03"


def _generator() -> Any:
    path = REPO_ROOT / "scripts" / "generate_group_constants.py"
    spec = importlib.util.spec_from_file_location("generate_group_constants_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _is_probable_prime(n: int, rounds: int = 16) -> bool:
    if n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(n)  # noqa: S311 -- Miller-Rabin witnesses, not a security use
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


# ------------------------------------------------------------------ DH groups


def test_every_w5_group_is_present() -> None:
    assert set(g.DH_GROUP_PRIMES) == {
        *(f"modp-group-{i}" for i in (1, 2, 5, 14, 15, 16, 17, 18)),
        *(f"ffdhe{b}" for b in (2048, 3072, 4096, 6144, 8192)),
    }


@pytest.mark.parametrize("name", sorted(g.DH_GROUP_PRIMES))
def test_each_prime_is_a_safe_prime_generated_by_two(name: str) -> None:
    prime = g.DH_GROUP_PRIMES[name][2]
    q = (prime - 1) // 2
    assert prime >> (prime.bit_length() - 64) == 2**64 - 1  # top 64 bits set
    assert prime & (2**64 - 1) == 2**64 - 1  # bottom 64 bits set
    assert pow(2, q, prime) == 1  # 2 generates the prime-order-q subgroup
    if prime.bit_length() <= 3072:  # Miller-Rabin on 8192 bits is slow; closed form covers it
        assert _is_probable_prime(prime)
        assert _is_probable_prime(q)


def test_generator_reparses_the_same_primes_from_the_rfcs() -> None:
    # parse_dh_groups() refuses any prime that differs from its RFC closed form.
    gen = _generator()
    assert {grp.name: grp.prime for grp in gen.parse_dh_groups()} == {
        name: prime for name, (_, _, prime) in g.DH_GROUP_PRIMES.items()
    }


@pytest.mark.parametrize("name", sorted(g.DH_GROUP_PRIMES))
def test_the_second_word_is_pi_or_e(name: str) -> None:
    # Below the top 64 one-bits sits floor(2^(n-130) * pi or e); its leading word
    # cannot be touched by the RFC's small k.
    gen = _generator()
    prime = g.DH_GROUP_PRIMES[name][2]
    bits = prime.bit_length()
    word = (prime >> (bits - 128)) & (2**64 - 1)
    expected = gen.floor_scaled_e(62) if name.startswith("ffdhe") else gen.floor_scaled_pi(62)
    assert word == expected


def test_modp_groups_14_and_16_agree_with_the_hand_profiles() -> None:
    assert g.DH_GROUP_PRIMES["modp-group-14"][2] == DH_MODP_GROUP14_PRIME
    assert g.DH_GROUP_PRIMES["modp-group-16"][2] == DH_MODP_GROUP16_PRIME


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI")
@pytest.mark.parametrize(
    ("name", "openssl_name"),
    [("ffdhe2048", "ffdhe2048"), ("ffdhe8192", "ffdhe8192"), ("modp-group-15", "modp_3072")],
)
def test_openssl_names_the_same_prime(name: str, openssl_name: str, tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.serialization import load_pem_parameters

    out = tmp_path / "p.pem"
    completed = subprocess.run(  # noqa: S603 — fixed argv, no shell
        [  # noqa: S607 — whichever openssl is on PATH is the oracle
            "openssl",
            "genpkey",
            "-genparam",
            "-algorithm",
            "DH",
            "-pkeyopt",
            f"group:{openssl_name}",
            "-out",
            str(out),
        ],
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        pytest.skip(f"this openssl does not name {openssl_name}")
    numbers = load_pem_parameters(out.read_bytes()).parameter_numbers()
    assert numbers.p == g.DH_GROUP_PRIMES[name][2]
    assert numbers.g == 2


def test_a_whole_prime_is_found_in_either_byte_order() -> None:
    prime = g.DH_GROUP_PRIMES["ffdhe3072"][2]
    raw = prime.to_bytes(384, "big")
    for blob in (raw, raw[::-1]):
        hits = scan_bignum_constants(b"\x00" * 32 + blob + b"\x00" * 32, GROUP_PROFILES)
        assert {h.registry_ref for h in hits} == {"ffdhe3072"}


def test_a_shared_pi_prefix_names_no_group() -> None:
    # Every MODP prime opens with the same FF run and pi digits; a prefix is not a group.
    prime = g.DH_GROUP_PRIMES["modp-group-18"][2]
    prefix = prime.to_bytes(1024, "big")[:120]
    profiles = ALL_PROFILES + GROUP_PROFILES
    assert scan_bignum_constants(b"\x00" * 16 + prefix + b"\x00" * 16, profiles) == ()


def test_group_14_gains_its_subgroup_order() -> None:
    q = (DH_MODP_GROUP14_PRIME - 1) // 2
    hits = scan_bignum_constants(q.to_bytes(256, "little"), GROUP_PROFILES)
    assert {(h.registry_ref, h.constant_name) for h in hits} == {("modp-group-14", "q")}


# ------------------------------------------------------------------ Twofish

_M32 = 0xFFFFFFFF


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def _gf(a: int, b: int, poly: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


def _mds_word(y: int, col: int) -> int:
    table = (g.TWOFISH_MDS0_LE, g.TWOFISH_MDS1_LE, g.TWOFISH_MDS2_LE, g.TWOFISH_MDS3_LE)[col]
    q = (g.TWOFISH_Q1, g.TWOFISH_Q0, g.TWOFISH_Q1, g.TWOFISH_Q0)[col]
    # MDSc tables are column c applied to q(x); invert q to apply the column to y itself.
    x = q.index(y)
    return int.from_bytes(table[4 * x : 4 * x + 4], "little")


class _Twofish:
    """Twofish from the generated tables alone (structure as Go's x/crypto/twofish)."""

    _ORDER = (
        (1, 0, 0, 1, 1),  # per column: q applied at stage 4..0 (index 0 = outermost)
        (0, 0, 1, 1, 0),
        (1, 1, 0, 0, 0),
        (0, 1, 1, 0, 1),
    )

    def __init__(self, key: bytes) -> None:
        q = (g.TWOFISH_Q0, g.TWOFISH_Q1)
        rs = g.TWOFISH_RS
        k = len(key) // 8
        s = [0] * 16
        for i in range(k):
            for j in range(4):
                for c in range(8):
                    s[4 * i + j] ^= _gf(key[8 * i + c], rs[8 * j + c], 0x14D)

        def h(byte_in: int, key_words: list[bytes]) -> int:
            word = 0
            for col in range(4):
                y = byte_in
                order = self._ORDER[col]
                # stages from innermost (k=4) to outermost
                for stage in range(len(key_words), 0, -1):
                    y = q[order[stage]][y] ^ key_words[stage - 1][col]
                y = q[order[0]][y]
                word ^= _mds_word(y, col)
            return word

        even = [key[8 * i : 8 * i + 4] for i in range(k)]
        odd = [key[8 * i + 4 : 8 * i + 8] for i in range(k)]
        self.k: list[int] = []
        for i in range(20):
            a = h(2 * i, even)
            b = _rol(h(2 * i + 1, odd), 8)
            self.k += [(a + b) & _M32, _rol((a + 2 * b) & _M32, 9)]
        sbox_keys = [bytes(s[4 * i : 4 * i + 4]) for i in range(k)][::-1]
        self.s = [[0] * 256 for _ in range(4)]
        for x in range(256):
            for col in range(4):
                y = x
                order = self._ORDER[col]
                for stage in range(k, 0, -1):
                    y = q[order[stage]][y] ^ sbox_keys[stage - 1][col]
                y = q[order[0]][y]
                self.s[col][x] = _mds_word(y, col)

    def _g(self, x: int) -> int:
        s = self.s
        return s[0][x & 255] ^ s[1][(x >> 8) & 255] ^ s[2][(x >> 16) & 255] ^ s[3][x >> 24]

    def encrypt(self, block: bytes) -> bytes:
        a, b, c, d = (
            int.from_bytes(block[i : i + 4], "little") ^ self.k[i // 4] for i in range(0, 16, 4)
        )
        for r in range(8):
            k = self.k[8 + 4 * r : 12 + 4 * r]
            t2 = self._g(_rol(b, 8))
            t1 = (self._g(a) + t2) & _M32
            c = _rol(c ^ ((t1 + k[0]) & _M32), 31)
            d = _rol(d, 1) ^ ((t2 + t1 + k[1]) & _M32)
            t2 = self._g(_rol(d, 8))
            t1 = (self._g(c) + t2) & _M32
            a = _rol(a ^ ((t1 + k[2]) & _M32), 31)
            b = _rol(b, 1) ^ ((t2 + t1 + k[3]) & _M32)
        out = (c ^ self.k[4], d ^ self.k[5], a ^ self.k[6], b ^ self.k[7])
        return b"".join(w.to_bytes(4, "little") for w in out)


def _go_vectors() -> list[tuple[bytes, bytes, bytes]]:
    text = (_TWOFISH / "twofish_test.go").read_text(encoding="utf-8")
    body = text[text.index("var testVectors") : text.index("func TestCipher")]
    arrays = [
        bytes(int(v, 16) for v in re.findall(r"0x([0-9A-Fa-f]{2})", chunk))
        for chunk in re.findall(r"\[\]byte\{([^}]*)\}", body)
    ]
    return [(arrays[i], arrays[i + 1], arrays[i + 2]) for i in range(0, len(arrays), 3)]


def _bc_vectors() -> list[tuple[bytes, bytes, bytes]]:
    text = (_TWOFISH / "TwofishTest.java").read_text(encoding="utf-8")
    keys = dict(re.findall(r'static String (key\d) = "([0-9a-fA-F]+)"', text))
    plain = bytes.fromhex(re.search(r'static String input = "([0-9A-Fa-f]+)"', text).group(1))  # type: ignore[union-attr]
    found = re.findall(r'Hex\.decode\((key\d)\)\),\s*input, "([0-9a-f]+)"', text)
    return [(bytes.fromhex(keys[name]), plain, bytes.fromhex(ct)) for name, ct in found]


def test_vectors_were_parsed() -> None:
    assert len(_go_vectors()) == 6
    assert len(_bc_vectors()) == 3


@pytest.mark.parametrize(("key", "plain", "cipher"), _go_vectors() + _bc_vectors())
def test_twofish_from_generated_tables_reproduces_reference_vectors(
    key: bytes, plain: bytes, cipher: bytes
) -> None:
    assert _Twofish(key).encrypt(plain) == cipher


def test_q_tables_are_permutations() -> None:
    assert sorted(g.TWOFISH_Q0) == list(range(256))
    assert sorted(g.TWOFISH_Q1) == list(range(256))


def test_every_twofish_table_is_found() -> None:
    for name in ("TWOFISH_Q0", "TWOFISH_Q1", "TWOFISH_MDS0_LE", "TWOFISH_MDS3_LE"):
        hits = scan_constants(b"\x00" * 8 + getattr(g, name) + b"\x00" * 8)
        assert {h.registry_ref for h in hits} == {"twofish"}, name


def test_generated_file_is_current() -> None:
    gen = _generator()
    groups = gen.parse_dh_groups()
    tables = gen.derive_twofish()
    gen.capa_cross_check(tables)
    rendered = gen.render(groups, gen.twofish_layouts(tables))
    path = (
        REPO_ROOT
        / "src"
        / "cbom_binary_scanner"
        / "_internal"
        / "x1"
        / "group_constants_generated.py"
    )
    assert path.read_text(encoding="utf-8") == rendered


def test_pipeline_reports_group_and_twofish_identities() -> None:
    from cbom_binary_scanner._internal.evidence import hypothesis_name
    from cbom_binary_scanner._internal.pipeline import (
        _promote_bignum_hits,
        _promote_constant_hits,
    )

    prime = g.DH_GROUP_PRIMES["ffdhe2048"][2]
    data = b"\x00" * 64 + prime.to_bytes(256, "little") + b"\x00" * 64 + g.TWOFISH_Q1
    bignum = _promote_bignum_hits(data, "x.bin", (), [0])
    fixed = _promote_constant_hits(data, "x.bin", (), [0])
    assert {hypothesis_name(r.hypothesis) for r in bignum} == {"ffdhe2048"}
    assert {hypothesis_name(r.hypothesis) for r in fixed} == {"twofish"}


def test_generator_refuses_a_structured_prime() -> None:
    """Commit 4708fc2: an all-00/FF special-form constant is not evidence on its own."""
    gen = _generator()
    assert not gen._is_informative((1 << 521) - 1)
    assert not gen._is_informative((1 << 224) - (1 << 96) + 1)
    for group in gen.parse_dh_groups():
        assert gen._is_informative(group.prime)
        assert gen._is_informative((group.prime - 1) // 2)
