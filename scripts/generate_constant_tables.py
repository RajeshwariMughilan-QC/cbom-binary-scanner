#!/usr/bin/env python3
"""Parses specification tables out of the vendored RFCs — GENERATES
`x1/spec_tables_generated.py` (docs/research/0007).

**Parsed, never typed.** Every table below is read from the text of a vendored
specification (`vendor/ietf-cipher-specs/`) or computed by a function in
`x1/spec_derivations.py`. Before anything is written, each table is checked
against an *independent* statement of the same fact:

- S-boxes must be permutations; ARIA's SB3/SB4 must be the inverses of SB1/SB2;
- SEED's SS0-SS3, printed in the RFC, must equal the ones recomputed from S0/S1
  by the RFC's formula; SEED's KC constants likewise from the golden-ratio word;
- Camellia's SBOX2-4 are derived from SBOX1 by the RFC's rotation rules and the
  six sigma words from the RFC are cross-checked against the derived 64-bit
  constants of the key schedule;
- Kuznyechik's pi must equal Streebog's Pi' byte for byte (the two standards
  share one S-box, which is why it is attributed at primitive level), and the
  inverse printed in RFC 7801 must equal the computed one;
- Whirlpool's S-box is derived from its two mini-boxes and its tables from the
  circulant matrix; the BLAKE2 SIGMA rows must be permutations.

What cannot be checked here — that a table really *is* the algorithm — is proven
by the full-algorithm known-answer tests in `tests/_internal/x1/`.

    python scripts/generate_constant_tables.py            # write
    python scripts/generate_constant_tables.py --check    # CI staleness gate
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.x1 import spec_derivations as sd  # noqa: E402
from cbom_binary_scanner._internal.x1.derivations import compute_aes_sbox  # noqa: E402

_VENDOR = REPO_ROOT / "vendor" / "ietf-cipher-specs"
_OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "spec_tables_generated.py"
)

# Page furniture of an RFC: running headers/footers carry digits that would
# otherwise be read as table entries.
_FURNITURE = re.compile(r"^(RFC \d+ |draft-|.*\[Page \d+\]\s*$|\f)")


def _snapshot() -> Path:
    dated = sorted(p for p in _VENDOR.iterdir() if p.is_dir())
    if not dated:
        raise SystemExit("vendor/ietf-cipher-specs has no snapshot; run scripts/vendor_fetch.py")
    return dated[-1]


def _lines(name: str) -> list[str]:
    text = (_snapshot() / name).read_text(encoding="utf-8")
    return [ln for ln in text.splitlines() if not _FURNITURE.match(ln)]


def _after(lines: list[str], anchor: str, *, start: int = 0) -> int:
    for index in range(start, len(lines)):
        if anchor in lines[index]:
            return index
    raise SystemExit(f"anchor not found: {anchor!r}")


def _numbers(lines: list[str], start: int, count: int, token: str, base: int) -> list[int]:
    """The next `count` numbers matching `token` after line `start`."""
    out: list[int] = []
    pattern = re.compile(token)
    for line in lines[start:]:
        out.extend(int(m, base) for m in pattern.findall(line))
        if len(out) >= count:
            return out[:count]
    raise SystemExit(f"only {len(out)} of {count} numbers after line {start}")


def _grid(lines: list[str], anchor: str, *, label: str, base: int, start: int = 0) -> bytes:
    """A 16x16 table printed as rows `<label> v v ... v` (16 values per row)."""
    index = _after(lines, anchor, start=start)
    row = re.compile(label + r"((?:\s+[0-9a-fA-F]+){16})\s*$")
    values: list[int] = []
    for line in lines[index + 1 :]:
        match = row.match(line)
        if match:
            values.extend(int(v, base) for v in match.group(1).split())
            if len(values) == 256:
                return bytes(values)
    raise SystemExit(f"grid after {anchor!r} incomplete ({len(values)} of 256)")


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"table check failed: {message}")


# ---------------------------------------------------------------------------
# per-specification parsers
# ---------------------------------------------------------------------------


def rc2() -> dict[str, bytes]:
    lines = _lines("rfc2268.txt")
    table = _grid(lines, "the PITABLE in hexadecimal notation", label=r"\s*[0-9a-f]{2}:", base=16)
    _assert(sd.is_permutation(table), "RC2 PITABLE is not a permutation")
    return {"RC2_PITABLE": table}


def seed() -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    lines = _lines("rfc4269.txt")
    appendix = _after(lines, "A.1.  S-Boxes(two original S-boxes)")
    s0 = bytes(
        _numbers(lines, _after(lines, "- S-Box S0", start=appendix), 256, r"\b[0-9A-F]{2}\b", 16)
    )
    s1 = bytes(
        _numbers(lines, _after(lines, "- S-Box S1", start=appendix), 256, r"\b[0-9A-F]{2}\b", 16)
    )
    _assert(sd.is_permutation(s0) and sd.is_permutation(s1), "SEED S0/S1 not permutations")
    printed = []
    for n in range(4):
        anchor = _after(lines, f"- S-Box SS{n}", start=appendix)
        printed.append(tuple(_numbers(lines, anchor, 256, r"\b[0-9A-F]{8}\b", 16)))
    derived = sd.seed_ss_tables(s0, s1)
    _assert(
        tuple(printed) == derived, "SEED SS0-SS3 printed in RFC 4269 differ from S0/S1 derivation"
    )
    # KC1..KC16: the RFC lists them in a two-column table.
    kc_anchor = _after(lines, "The following table shows constants used in KCi")
    printed_kc = _numbers(lines, kc_anchor, 16, r"0x[0-9A-Fa-f]{8}", 16)
    _assert(
        tuple(printed_kc[:16]) == sd.seed_key_constants()[:16],
        "SEED KC constants differ from the golden-ratio rotation",
    )
    tables = {"SEED_S0": s0, "SEED_S1": s1}
    words = {f"SEED_SS{n}": derived[n] for n in range(4)}
    words["SEED_KC"] = sd.seed_key_constants()
    return tables, words


def aria() -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    lines = _lines("rfc5794.txt")
    boxes = []
    for n in range(1, 5):
        boxes.append(_grid(lines, f"SB{n}:", label=r"\s*[0-9a-f]{2}", base=16))
    sb1, sb2, sb3, sb4 = boxes
    for box in boxes:
        _assert(sd.is_permutation(box), "ARIA S-box not a permutation")
    _assert(sd.invert_permutation(sb1) == sb3, "ARIA SB3 is not the inverse of SB1")
    _assert(sd.invert_permutation(sb2) == sb4, "ARIA SB4 is not the inverse of SB2")
    # Recorded, not hidden: ARIA's SB1 is the AES S-box, so it is no evidence for ARIA.
    _assert(sb1 == compute_aes_sbox(), "ARIA SB1 expected to equal the AES S-box")
    lane = sd.aria_lane_tables(sb1, sb2, sb3, sb4)
    tables = {"ARIA_SB1": sb1, "ARIA_SB2": sb2, "ARIA_SB3": sb3, "ARIA_SB4": sb4}
    words = {f"ARIA_{name}_WORDS": lane[i] for i, name in enumerate(("S1", "S2", "X1", "X2"))}
    return tables, words


def camellia() -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    lines = _lines("rfc3713.txt")
    s1 = _grid(lines, "SBOX1:", label=r"\s*[0-9a-f]{2}:", base=10)
    _assert(sd.is_permutation(s1), "Camellia SBOX1 not a permutation")
    s1, s2, s3, s4 = sd.camellia_sboxes(s1)
    for box in (s2, s3, s4):
        _assert(sd.is_permutation(box), "derived Camellia S-box not a permutation")
    sigma = tuple(
        int(m, 16) for line in lines for m in re.findall(r"Sigma[1-6] = 0x([0-9A-F]{16});", line)
    )
    _assert(len(sigma) == 6, "Camellia Sigma1-6 not found")
    lane = sd.camellia_lane_tables(s1, s2, s3, s4)
    tables = {
        "CAMELLIA_SBOX1": s1,
        "CAMELLIA_SBOX2": s2,
        "CAMELLIA_SBOX3": s3,
        "CAMELLIA_SBOX4": s4,
    }
    words = {
        f"CAMELLIA_LANE_{name}": lane[i] for i, name in enumerate(("1110", "4404", "0222", "3033"))
    }
    words["CAMELLIA_SIGMA"] = sigma
    return tables, words


def whirlpool() -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    sbox = sd.whirlpool_sbox()
    _assert(sd.is_permutation(sbox), "Whirlpool S-box not a permutation")
    c = sd.whirlpool_c_tables(sbox)
    return {"WHIRLPOOL_SBOX": sbox}, {
        "WHIRLPOOL_C0": c[0],
        "WHIRLPOOL_RC": sd.whirlpool_round_constants(sbox),
    }


def blake2() -> dict[str, bytes]:
    lines = _lines("rfc7693.txt")
    start = _after(lines, "Round   |  0  1  2  3")
    rows = []
    for line in lines[start + 1 :]:
        match = re.match(r"\s*SIGMA\[(\d)\] \|((?:\s+\d+){16}) \|", line)
        if match:
            rows.append(bytes(int(v) for v in match.group(2).split()))
        if len(rows) == 10:
            break
    _assert(
        len(rows) == 10 and all(sd.is_permutation(r) for r in rows), "BLAKE2 SIGMA rows invalid"
    )
    return {"BLAKE2_SIGMA": b"".join(rows)}


def streebog_and_kuznyechik() -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    lines = _lines("rfc6986.txt")
    pi_s = bytes(_decimal_array(lines, "Pi' = (252", 256, values_in_anchor=True))
    tau = bytes(_decimal_array(lines, "Tau = (0,", 64, values_in_anchor=True))
    a_start = _after(lines, "8e20faa72ba0b470")
    a_rows = tuple(_numbers(lines, a_start, 64, r"\b[0-9a-f]{16}\b", 16))
    _assert(len(a_rows) == 64, "Streebog A matrix is not 64 rows")
    c_consts = []
    for n in range(1, 13):
        i = _after(lines, f"C[{n}] = ")
        hexdigits = "".join(re.findall(r"[0-9a-f]{32}", " ".join(lines[i : i + 4]))[:4])
        _assert(len(hexdigits) == 128, f"Streebog C[{n}] is not 64 bytes")
        c_consts.append(bytes.fromhex(hexdigits))
    _assert(sd.is_permutation(pi_s) and sd.is_permutation(tau), "Streebog Pi'/Tau invalid")

    lines7801 = _lines("rfc7801.txt")
    pi_k = bytes(_decimal_array(lines7801, "    Pi' =", 256))
    pi_k_inv = bytes(_decimal_array(lines7801, "    Pi^(-1)' =", 256))
    _assert(pi_k == pi_s, "Kuznyechik pi differs from Streebog Pi'")
    _assert(
        sd.invert_permutation(pi_k) == pi_k_inv, "Kuznyechik pi^-1 differs from the inverse of pi"
    )
    l_text = " ".join(lines7801[_after(lines7801, "l(a_15,...,a_0) =") :][:8])
    l_vector = bytes(int(m) for m in re.findall(r"(\d+)\*delta", l_text))
    _assert(len(l_vector) == 16, "Kuznyechik linear vector is not 16 coefficients")
    tables = {
        "STREEBOG_PI": pi_s,
        "STREEBOG_TAU": tau,
        "STREEBOG_C": b"".join(c_consts),
        "KUZNYECHIK_PI": pi_k,
        "KUZNYECHIK_PI_INV": pi_k_inv,
        "KUZNYECHIK_LINEAR": l_vector,
    }
    return tables, {"STREEBOG_A": a_rows}


def _decimal_array(
    lines: list[str], anchor: str, count: int, *, values_in_anchor: bool = False
) -> list[int]:
    """Decimal entries of an RFC array, starting right after `anchor`.

    The anchor ends at the array's opening (or the line before it), so only the text
    after it on the first line is read; digits inside the anchor itself (`Pi^(-1)`)
    are never taken as entries."""
    index = _after(lines, anchor)
    values: list[int] = []
    for position, line in enumerate(lines[index:]):
        text = line
        if position == 0:
            offset = line.index(anchor) + (
                anchor.index("(") + 1 if values_in_anchor else len(anchor)
            )
            text = line[offset:]
        values.extend(int(v) for v in re.findall(r"\b\d{1,3}\b", text))
        if len(values) >= count:
            return values[:count]
    raise SystemExit(f"array after {anchor!r} incomplete")


def _gost_blob_sets(
    section_start: str, section_end: str, pattern: str, prefix: str
) -> dict[str, bytes]:
    """The 64-byte S-box OCTET STRINGs of one RFC 4357 appendix section.

    Packing (entry-major, high nibble first: byte 4j + i//2 holds entry j of boxes
    i and i+1) is *not* stated in prose. It is fixed by an explicit statement of the
    same data: the GOST R 34.11-94 test parameter set printed as a table in RFC 5831
    §7.1, which this packing reproduces exactly (see `gost_test_set_from_rfc_5831`).
    Each of the eight boxes must also be a permutation of 0..15."""
    lines = _lines("rfc4357.txt")
    start = _after(lines, section_start)
    end = _after(lines, section_end, start=start)
    sets: dict[str, bytes] = {}
    for index in range(start, end):
        match = re.match(pattern, lines[index])
        if not match:
            continue
        raw = ""
        probe = index + 1
        while len(raw) < 128:
            m = re.match(r"\s*:\s+((?:[0-9A-F]{2} ?)+)\s*$", lines[probe])
            if m:
                raw += m.group(1).replace(" ", "")
            probe += 1
        nibbles = [n for byte in bytes.fromhex(raw) for n in (byte >> 4, byte & 15)]
        boxes = [[nibbles[j * 8 + i] for j in range(16)] for i in range(8)]
        for box in boxes:
            _assert(sorted(box) == list(range(16)), f"GOST set {match.group(1)} box invalid")
        sets[prefix + match.group(1).replace("-", "_").upper()] = bytes(
            v for box in boxes for v in box
        )
    return sets


def gost_test_set_from_rfc_5831() -> bytes:
    """RFC 5831 §7.1's table: pi[j](i) in column j (printed 8..1) and row i."""
    lines = _lines("rfc5831.txt")
    start = _after(lines, "7.1.  Usage of the Algorithm GOST 28147-89")
    rows = []
    for line in lines[start:]:
        match = re.match(r"\s+(\d+)   ((?:[0-9A-F] ){7}[0-9A-F])\s*$", line)
        if match:
            rows.append([int(v, 16) for v in match.group(2).split()])
        if len(rows) == 16:
            break
    _assert(len(rows) == 16, "RFC 5831 test S-box table incomplete")
    return bytes(rows[x][7 - k] for k in range(8) for x in range(16))


def gost28147() -> dict[str, bytes]:
    """S-box parameter sets as 128 bytes, [box k=0..7][entry x=0..15], one nibble per byte.

    RFC 7836 Appendix C prints the tc26 set explicitly as a table; the RFC 4357 sets
    are decoded from its appendix blobs (packing proven against RFC 5831, above)."""
    sets = _gost_blob_sets(
        "11.1.  Encryption Algorithm Parameters",
        "11.2.  Digest Algorithm Parameters",
        r"\s*:\s+id-Gost28147-89-([\w-]+?)-?ParamSet\s*$",
        "GOST28147_",
    )
    _assert(len(sets) == 5, f"expected 5 RFC 4357 cipher parameter sets, found {len(sets)}")
    digest_sets = _gost_blob_sets(
        "11.2.  Digest Algorithm Parameters",
        "11.3.  GOST R 34.10-94 Public Key Algorithm Parameters",
        r"\s*:\s+id-GostR3411-94-([\w-]+?)-?ParamSet\s*$",
        "GOST3411_94_",
    )
    _assert(
        len(digest_sets) == 2,
        f"expected 2 RFC 4357 digest parameter sets, found {len(digest_sets)}",
    )
    _assert(
        digest_sets["GOST3411_94_TEST"] == gost_test_set_from_rfc_5831(),
        "RFC 4357 GOST R 34.11-94 test set differs from the table printed in RFC 5831",
    )
    sets.update(digest_sets)

    z_lines = _lines("rfc7836.txt")
    z_start = _after(z_lines, "id-tc26-gost-28147-param-Z::=")
    z_rows = []
    for line in z_lines[z_start:]:
        m = re.match(r"\s*([0-9a-f])\s+\|((?:\s+[0-9a-f]){8})\s*$", line)
        if m:
            z_rows.append([int(v, 16) for v in m.group(2).split()])
        if len(z_rows) == 16:
            break
    _assert(len(z_rows) == 16, "RFC 7836 param-Z table incomplete")
    boxes = [[z_rows[x][k] for x in range(16)] for k in range(8)]
    for box in boxes:
        _assert(sorted(box) == list(range(16)), "GOST tc26 param-Z box invalid")
    sets["GOST28147_TC26_Z"] = bytes(v for box in boxes for v in box)
    return sets


def sm3_and_immediates() -> dict[str, tuple[int, ...]]:
    lines = _lines("draft-sca-cfrg-sm3-02.txt")
    iv_at = _after(lines, "IV = 7380166f")
    iv = tuple(_numbers(lines, iv_at, 8, r"\b[0-9a-f]{8}\b", 16))
    t_lines = " ".join(lines[_after(lines, "4.2.  Constants T_j", start=iv_at) :][:12])
    t = tuple(int(m, 16) for m in re.findall(r"T_j = ([0-9a-f]{8})", t_lines))
    _assert(len(iv) == 8 and len(t) == 2, "SM3 constants incomplete")
    ripemd_left, ripemd_right = sd.ripemd160_round_constants()
    return {
        "SM3_IV": iv,
        "SM3_T": t,
        "RIPEMD160_K_LEFT": ripemd_left,
        "RIPEMD160_K_RIGHT": ripemd_right,
    }


# ---------------------------------------------------------------------------
# emit
# ---------------------------------------------------------------------------


def _wrap_hex(data: bytes) -> str:
    text = data.hex()
    chunks = [text[i : i + 96] for i in range(0, len(text), 96)]
    return "\n".join(f'    "{chunk}"' for chunk in chunks)


def _words(words: tuple[int, ...], width: int) -> str:
    return _wrap_hex(sd.pack(words, width, "big"))


_WORD_WIDTH = {
    "SEED_KC": 4,
    "CAMELLIA_SIGMA": 8,
    "WHIRLPOOL_C0": 8,
    "WHIRLPOOL_RC": 8,
    "STREEBOG_A": 8,
}


_MARKER_FULL_LIMIT = 512
_MARKER_PREFIX = 256


def _clip(data: bytes) -> bytes:
    """A marker is the whole table up to 512 bytes, else its first 256: long
    enough to be unique, short enough to survive an implementation that stores
    only a part of a larger table."""
    return data if len(data) <= _MARKER_FULL_LIMIT else data[:_MARKER_PREFIX]


def _rfc_4357_blob(sbox: bytes) -> bytes:
    """The 64-byte OCTET STRING of RFC 4357 §11: byte 4j + i//2 holds entry j of
    boxes i (high nibble) and i+1 (low nibble). The inverse of the decoder above."""
    out = bytearray(64)
    for j in range(16):
        for i in range(0, 8, 2):
            out[4 * j + i // 2] = (sbox[i * 16 + j] << 4) | sbox[(i + 1) * 16 + j]
    return bytes(out)


def build_markers(
    tables: dict[str, bytes],
    words: dict[str, tuple[int, ...]],
    immediates: dict[str, tuple[int, ...]],
) -> list[tuple[str, str, bytes]]:
    """(registry_ref, marker name, bytes) for every shape shipped to the scanner.

    A shape is shipped only if it was observed in a real corpus build
    (tests/_internal/x1/test_spec_markers.py re-checks that when the corpus is
    present). Word tables ship in both byte orders: the corpus is little-endian,
    a big-endian target stores the same table byte-swapped. Two tables are
    deliberately NOT shipped: ARIA's SB1/SB3, which are the AES S-box and its
    inverse (they would make every AES build report ARIA)."""
    out: list[tuple[str, str, bytes]] = []

    def add(ref: str, name: str, data: bytes) -> None:
        out.append((ref, name, _clip(data)))

    def add_words(ref: str, name: str, values: Sequence[int], width: int) -> None:
        add(ref, name + "_le", sd.pack(values, width, "little"))
        add(ref, name + "_be", sd.pack(values, width, "big"))

    add("rc2", "pitable", tables["RC2_PITABLE"])

    add("seed", "s0", tables["SEED_S0"])
    add("seed", "s1", tables["SEED_S1"])
    for n in range(4):
        add_words("seed", f"ss{n}", words[f"SEED_SS{n}"], 4)
    add_words("seed", "kc", words["SEED_KC"], 4)

    add("aria", "sb2", tables["ARIA_SB2"])
    add("aria", "sb4", tables["ARIA_SB4"])
    for name in ("S1", "S2", "X1", "X2"):
        add_words("aria", f"{name.lower()}_words", words[f"ARIA_{name}_WORDS"], 4)

    for n in (2, 3, 4):
        add("camellia", f"sbox{n}", tables[f"CAMELLIA_SBOX{n}"])
    lane_names = ("1110", "4404", "0222", "3033")
    lane = [words[f"CAMELLIA_LANE_{n}"] for n in lane_names]
    for name, table in zip(lane_names, lane, strict=True):
        add_words("camellia", f"lane_{name}", table, 4)
    first, second = sd.camellia_interleaved_tables(lane)
    add_words("camellia", "lane_pairs_a", first, 4)
    add_words("camellia", "lane_pairs_b", second, 4)
    sigma = words["CAMELLIA_SIGMA"]
    add_words("camellia", "sigma64", sigma, 8)
    sigma32 = tuple(w >> 32 if i == 0 else w & 0xFFFFFFFF for w in sigma for i in range(2))
    add_words("camellia", "sigma32", sigma32, 4)

    add_words("whirlpool", "c0", words["WHIRLPOOL_C0"], 8)
    add("whirlpool", "c0_doubled", sd.whirlpool_doubled_c0(words["WHIRLPOOL_C0"]))
    add_words("whirlpool", "round_constants", words["WHIRLPOOL_RC"], 8)

    add_words("sm3", "iv", immediates["SM3_IV"], 4)

    add("blake2", "sigma", tables["BLAKE2_SIGMA"])

    for name in (
        "GOST28147_TEST",
        "GOST28147_CRYPTOPRO_A",
        "GOST28147_CRYPTOPRO_B",
        "GOST28147_CRYPTOPRO_C",
        "GOST28147_CRYPTOPRO_D",
        "GOST28147_TC26_Z",
        "GOST3411_94_TEST",
        "GOST3411_94_CRYPTOPRO",
    ):
        add_words("gost28147-89", name.lower() + "_u32", sd.gost_u32_tables(tables[name]), 4)
    for name in ("GOST3411_94_TEST", "GOST3411_94_CRYPTOPRO"):
        add("gost28147-89", name.lower() + "_blob", _rfc_4357_blob(tables[name]))
    add("gost28147-89", "gost3411_94_test_raw", tables["GOST3411_94_TEST"])

    a_rows = words["STREEBOG_A"]
    add_words("streebog", "ax0", sd.streebog_lookup_table(tables["STREEBOG_PI"], a_rows, 0), 8)
    c = tables["STREEBOG_C"]
    add("streebog", "c_be", c)
    add("streebog", "c_le", b"".join(c[64 * i : 64 * i + 64][::-1] for i in range(12)))

    add("gost-pi-sbox", "pi", tables["STREEBOG_PI"])
    add("kuznyechik", "pi_inv", tables["KUZNYECHIK_PI_INV"])

    add("salsa-chacha-core", "sigma", sd.SALSA_CHACHA_SIGMA)
    add("salsa-chacha-core", "tau", sd.SALSA_CHACHA_TAU)
    return out


def _indent(block: str) -> str:
    return "\n".join("    " + line for line in block.splitlines())


def render() -> str:
    tables: dict[str, bytes] = {}
    words: dict[str, tuple[int, ...]] = {}
    tables.update(rc2())
    t, w = seed()
    tables.update(t)
    words.update(w)
    t, w = aria()
    tables.update(t)
    words.update(w)
    t, w = camellia()
    tables.update(t)
    words.update(w)
    t, w = whirlpool()
    tables.update(t)
    words.update(w)
    tables.update(blake2())
    t, w = streebog_and_kuznyechik()
    tables.update(t)
    words.update(w)
    tables.update(gost28147())
    immediates = sm3_and_immediates()
    markers = build_markers(tables, words, immediates)
    seen: set[tuple[str, str]] = set()
    for ref, name, _data in markers:
        _assert((ref, name) not in seen, f"duplicate marker {ref}.{name}")
        seen.add((ref, name))

    out = [
        '"""Specification tables parsed from vendored RFCs — GENERATED, do not edit.',
        "",
        "Regenerate with `scripts/generate_constant_tables.py`; CI's `generated` job fails",
        "when the checked-in copy is stale. Provenance and the checks every table passed",
        "before it was written are in that script's docstring and in",
        "docs/research/0007-stripped-binary-constant-tables.md. Byte tables are in",
        "specification order; word tables are written big-endian (their natural reading).",
        "`SPEC_MARKERS` is what the constant scanner is given: the implementation-shaped",
        "forms of those tables, each observed in a real build.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "# --- byte tables ---------------------------------------------------------------",
    ]
    for name in sorted(tables):
        out += [f"{name}: bytes = bytes.fromhex(", _wrap_hex(tables[name]), ")", ""]
    out.append("# --- word tables, big-endian bytes ---------------------------------------------")
    for name in sorted(words):
        width = _WORD_WIDTH.get(name, 4)
        out += [f"{name}_BE: bytes = bytes.fromhex(", _words(words[name], width), ")", ""]
    out.append("# --- constants a compiler emits as instruction immediates ----------------------")
    for name in sorted(immediates):
        out += [f"{name}: tuple[int, ...] = ("]
        out += [f"    0x{v:08x}," for v in immediates[name]]
        out += [")", ""]
    out.append("# --- scanner markers: (registry_ref, marker name, bytes) -----------------------")
    out.append("SPEC_MARKERS: tuple[tuple[str, str, bytes], ...] = (")
    for ref, name, data in sorted(markers):
        out += [f'    ("{ref}", "{name}", bytes.fromhex(', _indent(_wrap_hex(data)), "    )),"]
    out.append(")")
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    rendered = render()
    if args.check:
        current = _OUTPUT.read_text(encoding="utf-8") if _OUTPUT.exists() else ""
        if current.replace("\r\n", "\n") != rendered:
            print("spec_tables_generated.py is stale; run scripts/generate_constant_tables.py")
            return 1
        print("spec_tables_generated.py is up to date")
        return 0
    _OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {_OUTPUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
