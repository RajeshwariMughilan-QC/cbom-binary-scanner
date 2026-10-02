#!/usr/bin/env python3
"""Parses cipher/hash constant tables out of the vendored specifications —
GENERATES `x1/primitive_tables_generated.py`.

Dossier: `docs/research/0007-primitive-constant-tables.md`.

**Why this exists.** The X1 constant standard forbids trusting hex typed from
memory. `generate_cipher_tables.py` reads tables out of compiled builds by
symbol; that route cannot reach a table whose build has no symbol for it
(a stripped OpenSSL's SEED, RC2 or ARIA tables) and proves only that two
programs agree. This generator starts from the *specification text*
(`vendor/ietf-cipher-specs/`), parses the table, derives every other layout
arithmetically, and then — when `corpus/build` is present — requires each
layout it declares to occur in a real build. A table that no build contains is
a false negative wearing a clean scan, and is not emitted.

Sources of truth, in order of how much they are trusted:

1. A table printed in an RFC (RC2 PITABLE, SEED S0/S1, ARIA SB2/SB4, Camellia
   SBOX1, GOST 28147-89 / R 34.11-94 parameter sets, Streebog and Kuznyechik
   pi, Magma pi', BLAKE2 SIGMA, SM3 IV). Parsed, never retyped.
2. A constant with an arithmetic definition, computed here and compared with
   the RFC's printed value: ARIA's key constants (fractional bits of 1/pi),
   Camellia's Sigma (square roots of the first primes), SEED's SS-boxes
   (RFC 4269 section 2.2, from S0/S1 and the masks).
3. Whirlpool, which is ISO/IEC 10118-3 and not an RFC: its S-box is built from
   the specification's three 4-bit mini-boxes and then must equal the table in
   the builds. The mini-boxes are 48 nibbles typed here, but a wrong nibble
   cannot survive the equality check against 8 independent compiled copies of
   the full table, nor `tests/.../test_primitive_tables.py`'s digests.

Behavioural known-answer tests live in the test suite (RC2, SEED, Camellia, SM3,
BLAKE2, Whirlpool against independent implementations); they import the tables
this script writes.

    python scripts/generate_primitive_tables.py             # write
    python scripts/generate_primitive_tables.py --check     # CI staleness gate
    python scripts/generate_primitive_tables.py --corpus    # also require builds to contain them
"""

from __future__ import annotations

import argparse
import importlib.util
import math
import re
import sys
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_derivations() -> Any:
    """Load `x1/derivations.py` by path.

    Importing it as a package member would import `x1/profiles.py`, which imports the
    file this script writes — so a stale output file would stop the script that is
    meant to repair it.
    """
    path = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "derivations.py"
    spec = importlib.util.spec_from_file_location("_x1_derivations_standalone", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compute_aes_sbox = _load_derivations().compute_aes_sbox

_SPEC_ROOT = REPO_ROOT / "vendor" / "ietf-cipher-specs"
_CORPUS = REPO_ROOT / "corpus" / "build"
_OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "primitive_tables_generated.py"
)


# --------------------------------------------------------------------- spec text


def _spec(name: str) -> str:
    snapshots = sorted(p for p in _SPEC_ROOT.iterdir() if p.is_dir())
    if not snapshots:
        raise SystemExit(f"no snapshot under {_SPEC_ROOT} — run scripts/vendor_fetch.py")
    return (snapshots[-1] / name).read_text(encoding="utf-8", errors="replace")


def _is_page_break(line: str) -> bool:
    return (
        "\x0c" in line
        or "[Page" in line
        or line.startswith("RFC ")
        or line.startswith("Internet-Draft")
    )


def _numbers(
    text: str, anchor: str, count: int, *, base: int, label: str = "none"
) -> list[int] | None:
    """The `count` numbers of the table that follows `anchor`, or None.

    Tries each occurrence of the anchor and takes the first that yields
    *exactly* `count` contiguous values (page breaks inside a table are
    skipped), so a prose mention of the anchor cannot half-parse into a table.
    """
    token = re.compile(r"[0-9a-fA-F]{2}" if base == 16 else r"[0-9]{1,3}")
    for found in re.finditer(re.escape(anchor), text):
        lines = text[found.end() :].splitlines()
        out: list[int] = []
        skipped = 0
        for line in lines[:400]:
            if _is_page_break(line):
                continue
            tokens = [t for t in re.split(r"[,.\s()\[\];=]+", line.strip()) if t]
            if not tokens:
                continue  # blank lines also fill a page break inside a table
            if label == "colon":
                if not re.fullmatch(r"[0-9a-fA-F]{2}:", tokens[0]):
                    ok = False
                else:
                    tokens, ok = tokens[1:], True
            elif label == "bare":
                ok = len(tokens) == 17
                tokens = tokens[1:] if ok else tokens
            else:
                ok = True
            # RFC 5794 prints one SB4 entry as "9" for 0x09; a fixed 16-column row
            # tolerates that, a free-running list does not.
            pattern = re.compile(r"[0-9a-fA-F]{1,2}") if (base == 16 and label != "none") else token
            if label != "none" and ok and len(tokens) != 16:
                ok = False
            if not ok or not all(pattern.fullmatch(t) for t in tokens):
                if out:
                    break
                skipped += 1
                if skipped > 4:
                    break
                continue
            out.extend(int(t, base) for t in tokens)
            if len(out) >= count:
                break
        if len(out) == count:
            return out
    return None


def _need(values: list[int] | None, what: str) -> bytes:
    if values is None:
        raise SystemExit(f"could not parse {what} from the vendored specification")
    return bytes(values)


# --------------------------------------------------------------- arithmetic


def _atan_inverse(x: int, one: int) -> int:
    """arctan(1/x) scaled by `one`, by the Gregory series in integers."""
    total = term = one // x
    x2 = x * x
    n = 1
    sign = -1
    while term:
        term //= x2
        n += 2
        total += sign * (term // n)
        sign = -sign
    return total


def _pi_scaled(bits: int) -> int:
    """pi * 2**bits (floored), by Machin's formula with 64 guard bits."""
    one = 1 << (bits + 64)
    pi = 4 * (4 * _atan_inverse(5, one) - _atan_inverse(239, one))
    return pi >> 64


def _inverse_pi_floor(bits: int) -> int:
    guard = 96
    pi = _pi_scaled(bits + guard)  # pi * 2**(bits+guard)
    return ((1 << (2 * (bits + guard))) // pi) >> guard & ((1 << bits) - 1)


def _sqrt_fraction_after_hex_digit(prime: int) -> int:
    """frac(16 * sqrt(prime)) as a 64-bit integer (Camellia's Sigma derivation)."""
    scaled = math.isqrt(prime << (2 * 72)) << 4  # 16*sqrt(p) * 2**72
    return (scaled >> 8) & ((1 << 64) - 1)


def _inverse(table: bytes) -> bytes:
    out = bytearray(256)
    for index, value in enumerate(table):
        out[value] = index
    return bytes(out)


def _gf_mul(a: int, b: int, poly: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return result


def _words(values: list[int] | tuple[int, ...], order: str, width: int = 4) -> bytes:
    return b"".join(v.to_bytes(width, order) for v in values)  # type: ignore[arg-type]


# ------------------------------------------------------------------- the model


@dataclass
class Layout:
    """One byte layout of one table, and the corpus libraries that contain it."""

    constant: str
    blob: bytes
    description: str
    source: str
    # Libraries (first path component under corpus/build) the layout was
    # measured in. Declared, not discovered, so the output is deterministic
    # without a corpus; `--corpus` re-verifies the claim.
    observed: tuple[str, ...] = ()
    check: str = ""  # which verification level the layout reached


@dataclass
class Collected:
    layouts: list[Layout] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, layout: Layout) -> None:
        self.layouts.append(layout)


# Libraries (first path component under corpus/build) in which each layout was
# measured to occur, from `--discover` on 2026-10-02. Declared rather than
# discovered so the generated file is identical with or without a corpus;
# `--corpus` re-verifies every entry. A layout absent from this table occurs in
# no build and is not emitted.
_OBSERVED: dict[str, tuple[str, ...]] = {
    "RC2_PITABLE": (
        "aws-lc",
        "boringssl",
        "crypto++",
        "libgcrypt",
        "libressl",
        "libtomcrypt",
        "nettle",
        "openssl",
    ),
    "SEED_S0": ("botan", "crypto++"),
    "SEED_S1": ("botan", "crypto++"),
    "SEED_SS0_LE": ("botan", "libgcrypt", "libtomcrypt", "openssl"),
    "SEED_SS1_LE": ("botan", "libgcrypt", "libtomcrypt", "openssl"),
    "SEED_SS2_LE": ("botan", "libgcrypt", "libtomcrypt", "openssl"),
    "SEED_SS3_LE": ("botan", "libgcrypt", "libtomcrypt", "openssl"),
    "ARIA_X2": ("botan", "mbedtls"),
    "ARIA_S1_WORDS": ("botan", "crypto++", "libgcrypt", "openssl"),
    "ARIA_S2_WORDS": ("botan", "crypto++", "libgcrypt", "openssl"),
    "ARIA_X1_WORDS": ("botan", "crypto++", "libgcrypt", "openssl"),
    "ARIA_X2_WORDS": ("botan", "crypto++", "libgcrypt", "openssl"),
    "ARIA_KEY_CONSTANTS_BE": ("mbedtls",),
    "ARIA_KEY_CONSTANTS_WORDS_LE": ("botan", "crypto++", "libgcrypt", "openssl"),
    "CAMELLIA_SIGMA_LE": ("libgcrypt", "libtomcrypt", "openssl"),
    "CAMELLIA_SIGMA_BE": ("mbedtls",),
    "WHIRLPOOL_C0_LE": ("botan", "crypto++", "libgcrypt", "libtomcrypt"),
    "WHIRLPOOL_C0_ROWS_X2": ("openssl",),
    "SM3_IV_LE": ("botan", "crypto++", "libgcrypt", "nettle", "openssl"),
    "GOSTR3411_TEST_SBOX": ("botan",),
    "GOSTR3411_TEST_NIBBLES": ("crypto++",),
    "GOSTR3411_CRYPTOPRO_SBOX": ("botan",),
    "GOST_PI": ("botan", "gnutls"),
    "GOST_PI_INVERSE": ("botan", "gnutls"),
    "BLAKE2_SIGMA": ("aws-lc", "boringssl", "botan", "libsodium", "libtomcrypt"),
}


def _bijection(blob: bytes, what: str) -> None:
    if sorted(blob) != list(range(256)):
        raise SystemExit(f"{what} is not a permutation of 0..255")


def collect() -> Collected:
    out = Collected()
    aes = bytes(compute_aes_sbox())
    aes_inv = _inverse(aes)

    # ------------------------------------------------------------------ RC2
    rfc2268 = _spec("rfc2268.txt")
    pitable = _need(
        _numbers(rfc2268, "the PITABLE in hexadecimal notation:", 256, base=16, label="colon"),
        "RC2 PITABLE (RFC 2268)",
    )
    _bijection(pitable, "RC2 PITABLE")
    out.add(
        Layout(
            "RC2_PITABLE",
            pitable,
            "RC2 PITABLE, the 256-byte permutation of RFC 2268 section 2",
            "RFC 2268 section 2 (parsed)",
            check="behavioural: key schedule + cipher reproduce cryptography/pycryptodome RC2",
        )
    )

    # ----------------------------------------------------------------- SEED
    rfc4269 = _spec("rfc4269.txt")
    s0 = _need(_numbers(rfc4269, "- S-Box S0", 256, base=16), "SEED S0 (RFC 4269)")
    s1 = _need(_numbers(rfc4269, "- S-Box S1", 256, base=16), "SEED S1 (RFC 4269)")
    _bijection(s0, "SEED S0")
    _bijection(s1, "SEED S1")
    masks = [int(m, 16) for m in re.findall(r"m[0-3]\s*=\s*0x([0-9a-fA-F]{2})", rfc4269)[:4]]
    if len(masks) != 4:
        raise SystemExit("could not parse SEED masks m0..m3 from RFC 4269")
    m0, m1, m2, m3 = masks

    def ss(i: int, x: int) -> int:
        a, b = s0[x], s1[x]
        parts = [
            (a & m3, a & m2, a & m1, a & m0),
            (b & m0, b & m3, b & m2, b & m1),
            (a & m1, a & m0, a & m3, a & m2),
            (b & m2, b & m1, b & m0, b & m3),
        ][i]
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]

    ss_tables = [[ss(i, x) for x in range(256)] for i in range(4)]
    out.add(
        Layout(
            "SEED_S0",
            s0,
            "SEED's 8-bit S-box S0",
            "RFC 4269 appendix A.1 (parsed)",
            check="behavioural: SS-boxes built from S0/S1 reproduce cryptography SEED",
        )
    )
    out.add(
        Layout(
            "SEED_S1",
            s1,
            "SEED's 8-bit S-box S1",
            "RFC 4269 appendix A.1 (parsed)",
            check="behavioural: as SEED_S0",
        )
    )
    for i, table in enumerate(ss_tables):
        out.add(
            Layout(
                f"SEED_SS{i}_LE",
                _words(table, "little"),
                f"SEED's extended SS-box SS{i} as 256 little-endian 32-bit words (1 KiB)",
                "derived from S0/S1 and m0..m3 per RFC 4269 section 2.2",
                check="behavioural: SS-boxes reproduce cryptography SEED",
            )
        )

    # ---------------------------------------------------------------- ARIA
    rfc5794 = _spec("rfc5794.txt")
    sb = {
        n: _need(_numbers(rfc5794, f"{n}:", 256, base=16, label="bare"), f"ARIA {n} (RFC 5794)")
        for n in ("SB1", "SB2", "SB3", "SB4")
    }
    for name, blob in sb.items():
        _bijection(blob, f"ARIA {name}")
    if sb["SB1"] != aes or sb["SB3"] != aes_inv:
        raise SystemExit("ARIA SB1/SB3 no longer equal AES's S-box pair — re-examine the rejection")
    if sb["SB4"] != _inverse(sb["SB2"]):
        raise SystemExit("ARIA SB4 is not the inverse of SB2")
    out.notes.append(
        "ARIA SB1 / SB3 (S1 / X1 as bytes): byte-identical to the AES S-box and its inverse — "
        "not emitted as byte tables, they would make every AES build report ARIA. Their 32-bit "
        "word layouts below are not AES tables and are emitted."
    )
    out.add(
        Layout(
            "ARIA_X2",
            sb["SB4"],
            "ARIA's X2 box (inverse of S2) as bytes",
            "RFC 5794 section 2.4.4 (parsed; inverse of SB2 asserted)",
            check="two-source: RFC text equals the table in Botan builds",
        )
    )
    word_layouts = {
        # (name, source box, byte pattern of the 32-bit word, 1 = box value, 0 = zero)
        "ARIA_S1_WORDS": ("S1", sb["SB1"], (1, 1, 1, 0)),
        "ARIA_S2_WORDS": ("S2", sb["SB2"], (1, 1, 0, 1)),
        "ARIA_X1_WORDS": ("X1", sb["SB3"], (1, 0, 1, 1)),
        "ARIA_X2_WORDS": ("X2", sb["SB4"], (0, 1, 1, 1)),
    }
    for constant, (label, box, pattern) in word_layouts.items():
        blob = b"".join(bytes(v if keep else 0 for keep in pattern) for v in box)
        out.add(
            Layout(
                constant,
                blob,
                f"ARIA's {label} box widened to the 32-bit words OpenSSL indexes (1 KiB)",
                "derived from RFC 5794 SB1..SB4; the word pattern is OpenSSL's `aria.c`",
                check="two-source: RFC text equals the table in OpenSSL builds",
            )
        )
    c_words = [int(h, 16) for h in re.findall(r"C[123]\s*=\s*0x([0-9a-f]{32})", rfc5794)]
    if len(c_words) != 3:
        raise SystemExit("could not parse ARIA C1..C3 from RFC 5794")
    derived = _inverse_pi_floor(384).to_bytes(48, "big")
    printed = b"".join(c.to_bytes(16, "big") for c in c_words)
    if derived != printed:
        raise SystemExit("ARIA C1..C3 do not equal the fractional bits of 1/pi")
    out.add(
        Layout(
            "ARIA_KEY_CONSTANTS_BE",
            printed,
            "ARIA's C1||C2||C3 (first 384 fractional bits of 1/pi), big-endian bytes",
            "RFC 5794 section 2.2; equals the computed fractional bits of 1/pi",
            check="two-source: RFC text equals 1/pi and the table in builds",
        )
    )
    out.add(
        Layout(
            "ARIA_KEY_CONSTANTS_WORDS_LE",
            b"".join(
                int.from_bytes(printed[i : i + 4], "big").to_bytes(4, "little")
                for i in range(0, 48, 4)
            ),
            "ARIA's C1||C2||C3 as little-endian 32-bit words (OpenSSL's layout)",
            "as ARIA_KEY_CONSTANTS_BE, word-swapped",
            check="two-source: as above",
        )
    )

    # ------------------------------------------------------------- Camellia
    rfc3713 = _spec("rfc3713.txt")
    sigmas = [int(h, 16) for h in re.findall(r"Sigma[1-6]\s*=\s*0x([0-9A-Fa-f]{16})", rfc3713)]
    if len(sigmas) != 6:
        raise SystemExit("could not parse Camellia Sigma1..6 from RFC 3713")
    for sigma, prime in zip(sigmas, (2, 3, 5, 7, 11, 13), strict=True):
        if sigma != _sqrt_fraction_after_hex_digit(prime):
            raise SystemExit(f"Camellia Sigma for sqrt({prime}) does not match its derivation")
    out.add(
        Layout(
            "CAMELLIA_SIGMA_LE",
            b"".join(s.to_bytes(8, "little") for s in sigmas),
            "Camellia's Sigma1..Sigma6 as little-endian 64-bit words",
            "RFC 3713 section 2.4; equals frac(16*sqrt(p)) for p = 2,3,5,7,11,13",
            check="behavioural: key schedule built from them reproduces cryptography Camellia",
        )
    )
    out.add(
        Layout(
            "CAMELLIA_SIGMA_BE",
            b"".join(s.to_bytes(8, "big") for s in sigmas),
            "Camellia's Sigma1..Sigma6 as big-endian 64-bit words",
            "as CAMELLIA_SIGMA_LE",
            check="behavioural: as CAMELLIA_SIGMA_LE",
        )
    )
    sbox1 = _need(
        _numbers(rfc3713, "SBOX1:", 256, base=10, label="colon"), "Camellia SBOX1 (RFC 3713)"
    )
    _bijection(sbox1, "Camellia SBOX1")

    # ------------------------------------------------------------ Whirlpool
    # The three 4-bit mini-boxes of ISO/IEC 10118-3 (E, its inverse, R); see the
    # module docstring for why 48 typed nibbles are tolerable here.
    e_box = (0x1, 0xB, 0x9, 0xC, 0xD, 0x6, 0xF, 0x3, 0xE, 0x8, 0x7, 0x4, 0xA, 0x2, 0x5, 0x0)
    r_box = (0x7, 0xC, 0xB, 0xD, 0xE, 0x4, 0x9, 0xF, 0x6, 0x3, 0x8, 0xA, 0x2, 0x5, 0x1, 0x0)
    e_inv = [0] * 16
    for index, value in enumerate(e_box):
        e_inv[value] = index
    wsbox = bytearray(256)
    for u in range(256):
        hi, lo = u >> 4, u & 15
        r = r_box[e_box[hi] ^ e_inv[lo]]
        wsbox[u] = (e_box[e_box[hi] ^ r] << 4) | e_inv[e_inv[lo] ^ r]
    _bijection(bytes(wsbox), "Whirlpool S-box")
    rows = [bytes(_gf_mul(s, c, 0x11D) for c in (1, 1, 4, 1, 8, 5, 2, 9)) for s in wsbox]
    out.add(
        Layout(
            "WHIRLPOOL_C0_LE",
            b"".join(r[::-1] for r in rows),
            "Whirlpool's round table C0: 256 little-endian 64-bit words, 2 KiB (Botan's `WHIRL_S`)",
            "derived from the ISO/IEC 10118-3 mini-boxes and the circulant (1,1,4,1,8,5,2,9)",
            check="behavioural: a Whirlpool built from it matches OpenSSL digests; equals builds",
        )
    )
    out.add(
        Layout(
            "WHIRLPOOL_C0_ROWS_X2",
            b"".join(r + r for r in rows),
            "Whirlpool's C0 as OpenSSL stores it: each 8-byte row written twice (4 KiB)",
            "as WHIRLPOOL_C0_LE, row order and duplication as in OpenSSL's wp_block.c",
            check="behavioural: as WHIRLPOOL_C0_LE",
        )
    )

    # ------------------------------------------------------------------ SM3
    draft = _spec("draft-sca-cfrg-sm3-02.txt")
    found = re.search(r"IV = ((?:[0-9a-f]{8}\s+){7}[0-9a-f]{8})", draft)
    if found is None:
        raise SystemExit("could not parse the SM3 IV from the draft")
    iv = [int(w, 16) for w in found.group(1).split()]
    out.add(
        Layout(
            "SM3_IV_BE",
            _words(iv, "big"),
            "SM3's initial value V0 as eight big-endian words",
            "draft-sca-cfrg-sm3-02 section 4.1 (parsed)",
            check="behavioural: a full SM3 from it reproduces hashlib.sm3",
        )
    )
    out.add(
        Layout(
            "SM3_IV_LE",
            _words(iv, "little"),
            "SM3's initial value V0 as eight little-endian words (how OpenSSL and Botan store it)",
            "as SM3_IV_BE",
            check="behavioural: a full SM3 from it reproduces hashlib.sm3",
        )
    )

    # ------------------------------------------- GOST 28147-89 / R 34.11-94
    rfc4357 = _spec("rfc4357.txt")

    def octets(oid_name: str) -> tuple[bytes, bytes | None]:
        """(the 64-byte octet string, the nibble matrix comment if the RFC has one)."""
        for found_oid in re.finditer(re.escape(oid_name), rfc4357):
            tail = rfc4357[found_oid.end() :].splitlines()[:60]
            if not any("OCTET STRING" in line for line in tail[:16]):
                continue
            first = next(n for n, line in enumerate(tail) if "OCTET STRING" in line)
            stop = next(
                (
                    n
                    for n, line in enumerate(tail)
                    if n > first and ("INTEGER" in line or "OCTET STRING" in line)
                ),
                len(tail),
            )
            tail = tail[:stop]
            rows_hex = [re.fullmatch(r"\s*:\s+((?:[0-9A-F]{2} ?){16})\s*", line) for line in tail]
            data = [bytes.fromhex(m.group(1).replace(" ", "")) for m in rows_hex if m]
            if len(data) != 4:
                continue
            blob = b"".join(data)
            matrix = [
                re.fullmatch(r"\s*--\s+((?:[0-9A-F]\s+){7}[0-9A-F])\s*", line) for line in tail
            ]
            grid = [m.group(1).split() for m in matrix if m]
            nibbles: bytes | None = None
            if len(grid) == 16:
                # K1..K8 are the columns; the octet string packs row i as 4 bytes.
                packed = b"".join(
                    bytes((int(row[2 * k], 16) << 4) | int(row[2 * k + 1], 16) for k in range(4))
                    for row in grid
                )
                if packed != blob:
                    raise SystemExit(
                        f"{oid_name}: RFC 4357's nibble matrix disagrees with its octets"
                    )
                nibbles = bytes(int(grid[i][j], 16) for j in range(8) for i in range(16))
            return blob, nibbles
        raise SystemExit(f"could not parse the S-box of {oid_name} from RFC 4357")

    gost_sets = {
        "GOST28147_TEST": "id-Gost28147-89-TestParamSet",
        "GOST28147_CRYPTOPRO_A": "id-Gost28147-89-CryptoPro-A-ParamSet",
        "GOST28147_CRYPTOPRO_B": "id-Gost28147-89-CryptoPro-B-ParamSet",
        "GOST28147_CRYPTOPRO_C": "id-Gost28147-89-CryptoPro-C-ParamSet",
        "GOST28147_CRYPTOPRO_D": "id-Gost28147-89-CryptoPro-D-ParamSet",
        "GOSTR3411_TEST": "id-GostR3411-94-TestParamSet",
        "GOSTR3411_CRYPTOPRO": "id-GostR3411-94-CryptoProParamSet",
    }
    for constant, oid_name in gost_sets.items():
        blob, nibbles = octets(oid_name)
        out.add(
            Layout(
                f"{constant}_SBOX",
                blob,
                f"GOST S-box of {oid_name}, the 64-byte `Gost28147-89-UZ` octet string",
                "RFC 4357 section 11 (parsed; checked against the RFC's own K1..K8 matrix)",
                check="two-source: RFC octets equal RFC matrix; equals the table in builds",
            )
        )
        if nibbles is not None:
            out.add(
                Layout(
                    f"{constant}_NIBBLES",
                    nibbles,
                    f"GOST S-box of {oid_name} as eight 16-entry nibble rows, one nibble per byte",
                    "RFC 4357 section 11 K1..K8 matrix (parsed)",
                    check="two-source: derived from the RFC matrix, equals RFC octets",
                )
            )
    rfc8891 = _spec("rfc8891.txt")
    pi_rows = re.findall(r"Pi'_([0-7]) = \(([0-9, ]+)\);", rfc8891)
    if len(pi_rows) != 8:
        raise SystemExit("could not parse Magma pi'_0..7 from RFC 8891")
    out.add(
        Layout(
            "MAGMA_PI_NIBBLES",
            bytes(int(v) for _, row in pi_rows for v in row.split(",")),
            "Magma's eight 4-bit S-boxes pi'_0..pi'_7, one nibble per byte (128 bytes)",
            "RFC 8891 section 4.1 (parsed)",
            check="two-source: parsed; not yet seen in a corpus build",
        )
    )

    # ---------------------------------------------- Streebog / Kuznyechik pi
    rfc6986 = _spec("rfc6986.txt")
    rfc7801 = _spec("rfc7801.txt")
    pi_streebog = _need(_numbers(rfc6986, "Pi' =", 256, base=10), "Streebog pi' (RFC 6986)")
    pi_kuz = _need(_numbers(rfc7801, "Pi' =", 256, base=10), "Kuznyechik pi' (RFC 7801)")
    _bijection(pi_streebog, "Streebog pi'")
    _bijection(pi_kuz, "Kuznyechik pi'")
    if pi_streebog != pi_kuz:
        raise SystemExit("Streebog and Kuznyechik pi' differ — split the profile")
    out.notes.append(
        "Streebog (RFC 6986) and Kuznyechik (RFC 7801) print the same pi': one table, so a "
        "match proves the shared GOST R 34.12/34.11 substitution and nothing finer."
    )
    out.add(
        Layout(
            "GOST_PI",
            pi_kuz,
            "pi', the 256-byte substitution shared by Streebog and Kuznyechik",
            "RFC 7801 and RFC 6986 (parsed; the two are asserted identical)",
            check="two-source: both RFCs and Botan builds agree",
        )
    )
    out.add(
        Layout(
            "GOST_PI_INVERSE",
            _inverse(pi_kuz),
            "the inverse of pi' (Kuznyechik decryption)",
            "computed by inverting RFC 7801's pi'",
            check="two-source: derived inverse equals the table in Botan builds",
        )
    )

    # --------------------------------------------------------------- BLAKE2
    rfc7693 = _spec("rfc7693.txt")
    sigma_rows: list[int] = []
    for k in range(10):
        row = re.search(rf"SIGMA\[{k}\]\s*\|((?:\s*\d+){{16}})\s*\|", rfc7693)
        if row is None:
            raise SystemExit(f"could not parse BLAKE2 SIGMA[{k}] from RFC 7693")
        values = [int(v) for v in row.group(1).split()]
        if sorted(values) != list(range(16)):
            raise SystemExit(f"BLAKE2 SIGMA[{k}] is not a permutation of 0..15")
        sigma_rows.extend(values)
    out.add(
        Layout(
            "BLAKE2_SIGMA",
            bytes(sigma_rows),
            "BLAKE2's SIGMA message schedule, ten rows of sixteen bytes (BLAKE2b's rows "
            "10 and 11 repeat rows 0 and 1, so this is a prefix of its twelve-row table)",
            "RFC 7693 section 2.7 (parsed)",
            check="behavioural: BLAKE2b/2s built from it reproduce hashlib",
        )
    )

    kept = []
    for layout in out.layouts:
        observed = _OBSERVED.get(layout.constant)
        if not observed:
            out.notes.append(
                f"{layout.constant}: parsed and valid, but found in no corpus build — not emitted"
            )
            continue
        layout.observed = observed
        kept.append(layout)
    out.layouts = kept
    for layout in out.layouts:
        if len(layout.blob) == 256 and layout.blob in (aes, aes_inv):
            raise SystemExit(f"{layout.constant} is byte-identical to an AES table")
    return out


# ------------------------------------------------------------------- the corpus


def verify_against_corpus(layouts: list[Layout]) -> list[str]:
    """Problems found: a declared layout missing from the libraries it names."""
    if not _CORPUS.is_dir():
        return ["no corpus at corpus/build — cannot verify observed libraries"]
    by_library: dict[str, list[Path]] = {}
    for path in sorted(p for p in _CORPUS.rglob("*") if p.is_file()):
        if path.suffix in {".json", ".toml", ".md", ".py", ".txt"}:
            continue
        by_library.setdefault(path.relative_to(_CORPUS).parts[0], []).append(path)
    problems = []
    for layout in layouts:
        for library in layout.observed:
            hit = False
            for path in by_library.get(library, []):
                if layout.blob in path.read_bytes():
                    hit = True
                    break
            if not hit:
                problems.append(f"{layout.constant}: not found in any {library} corpus artifact")
        if not layout.observed:
            problems.append(f"{layout.constant}: declared as observed nowhere (informational)")
    return problems


def discover(layouts: list[Layout]) -> None:
    by_library: dict[str, list[Path]] = {}
    for path in sorted(p for p in _CORPUS.rglob("*") if p.is_file()):
        if path.suffix in {".json", ".toml", ".md", ".py", ".txt"}:
            continue
        by_library.setdefault(path.relative_to(_CORPUS).parts[0], []).append(path)
    cache: dict[Path, bytes] = {}
    for layout in layouts:
        seen = []
        for library, paths in by_library.items():
            for path in paths:
                data = cache.get(path)
                if data is None:
                    data = path.read_bytes()
                    if len(cache) < 6:
                        cache[path] = data
                if layout.blob in data:
                    seen.append(library)
                    break
        print(f"{layout.constant:34s} {len(layout.blob):5d}  {','.join(seen) or '-'}")


# --------------------------------------------------------------------- output


def render(collected: Collected) -> str:
    lines = [
        '"""Constant tables parsed from the specifications — GENERATED, do not edit.',
        "",
        "Regenerate with `scripts/generate_primitive_tables.py`; CI's `generated` job",
        "fails when the checked-in copy is stale. Dossier:",
        "`docs/research/0007-primitive-constant-tables.md`.",
        "",
        "Every table here was parsed from `vendor/ietf-cipher-specs/` (or, for",
        "Whirlpool, built from the ISO/IEC 10118-3 mini-boxes), every other layout was",
        "derived arithmetically from it, and each layout names the corpus libraries",
        "that were measured to contain it. The `check` line says what verified it:",
        "`behavioural` means a test reproduces an independent implementation's output",
        "with the table, `two-source` means the specification text and a compiled",
        "build agree byte for byte.",
        "",
        "Decisions recorded so an absence reads as one:",
    ]
    for note in collected.notes or ["none"]:
        wrapped = textwrap.wrap(note, width=94, subsequent_indent="  ")
        lines += [f"- {wrapped[0]}", *wrapped[1:]]
    lines += ['"""', "", "from __future__ import annotations"]
    for layout in collected.layouts:
        lines.append("")
        observed = ", ".join(layout.observed) or "no corpus library yet"
        for text in (
            f"{layout.description}.",
            f"Source: {layout.source}.",
            f"Seen in: {observed}. Check: {layout.check}.",
        ):
            lines += [f"# {part}" for part in textwrap.wrap(text, width=96)]
        hexed = layout.blob.hex()
        one_line = f'{layout.constant}: bytes = bytes.fromhex("{hexed}")'
        if len(one_line) <= 100:
            lines.append(one_line)  # what `ruff format` would make of the wrapped form
            continue
        lines.append(f"{layout.constant}: bytes = bytes.fromhex(")
        for start in range(0, len(hexed), 96):
            lines.append(f'    "{hexed[start : start + 96]}"')
        lines.append(")")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the file is stale")
    parser.add_argument("--corpus", action="store_true", help="verify observed libraries")
    parser.add_argument(
        "--discover", action="store_true", help="list libraries holding each layout"
    )
    args = parser.parse_args(argv)

    collected = collect()
    if args.discover:
        discover(collected.layouts)
        return 0
    if args.corpus:
        problems = verify_against_corpus(collected.layouts)
        for problem in problems:
            print(f"  {problem}")
        if any("informational" not in p for p in problems):
            return 1
    rendered = render(collected)
    if args.check:
        current = _OUTPUT.read_text(encoding="utf-8") if _OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{_OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{_OUTPUT.relative_to(REPO_ROOT)} is up to date")
        return 0
    _OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {_OUTPUT.relative_to(REPO_ROOT)}: {len(collected.layouts)} layouts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
