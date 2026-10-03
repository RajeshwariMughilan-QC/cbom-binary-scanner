#!/usr/bin/env python3
"""Parses finite-field DH group primes and Twofish tables out of vendored sources —
GENERATES `x1/group_constants_generated.py`.

Dossier: `docs/research/0012-dh-groups-and-twofish-constants.md`.

DH groups (`vendor/ietf-dh-groups/`): each prime is parsed from the RFC's hex block and
must equal the closed form the same RFC prints beside it, computed here from pi or e by
integer series. `--oracle` additionally compares every group OpenSSL still names with the
prime OpenSSL itself produces (dev-time; needs the `openssl` CLI and `cryptography`).

Twofish (`vendor/twofish-reference/`): q0/q1 are *derived* from the paper's 4-bit
permutations t0..t3 (carried by Go's test suite) by the paper's construction, then must
equal the tables in two independently written implementations (Go `sbox`, Bouncy Castle
`P`). The MDS tables are computed over GF(2^8)/0x169 from the spec's coefficients; the RS
matrix is parsed from Go. Behavioural KATs live in `tests/_internal/x1/test_group_constants.py`.

`--corpus` lists which `corpus/build` artifacts hold each layout; the result is recorded
in `_OBSERVED` below, and a layout no build holds is not emitted (dossier 0007's rule).

    python scripts/generate_group_constants.py            # write
    python scripts/generate_group_constants.py --check    # CI staleness gate
    python scripts/generate_group_constants.py --corpus   # measure corpus occurrence
    python scripts/generate_group_constants.py --oracle   # compare with OpenSSL
"""

from __future__ import annotations

import argparse
import re
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_DH_ROOT = REPO_ROOT / "vendor" / "ietf-dh-groups"
_TWOFISH_ROOT = REPO_ROOT / "vendor" / "twofish-reference"
_CORPUS = REPO_ROOT / "corpus" / "build"
_OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "group_constants_generated.py"
)

# Same threshold as `native/bignum_scanner._MIN_INFORMATIVE_FRACTION` (commit 4708fc2).
_MIN_INFORMATIVE_FRACTION = 0.25


def _latest(root: Path) -> Path:
    snapshots = sorted(p for p in root.iterdir() if p.is_dir())
    if not snapshots:
        raise SystemExit(f"no snapshot under {root}")
    return snapshots[-1]


def _strip_page_breaks(text: str) -> str:
    # RFC pagination: footer line, form feed, header line. Drop both lines.
    text = re.sub(r"\n[^\n]*\[Page \d+\]\n\f?\n?RFC \d+[^\n]*\n", "\n", text)
    return text.replace("\f", "")


# ------------------------------------------------------------------ pi and e


def _arctan_inv(x: int, one: int) -> int:
    total, term, n, sign = 0, one // x, 1, 1
    x2 = x * x
    while term:
        total += sign * (term // n)
        term //= x2
        n += 2
        sign = -sign
    return total


def floor_scaled_pi(bits: int) -> int:
    """floor(2^bits * pi), by Machin's formula with 64 guard bits."""
    guard = 64
    one = 1 << (bits + guard)
    pi = 4 * (4 * _arctan_inv(5, one) - _arctan_inv(239, one))
    return pi >> guard


def floor_scaled_e(bits: int) -> int:
    """floor(2^bits * e), by the series sum 1/k! with 64 guard bits."""
    guard = 64
    one = 1 << (bits + guard)
    total, term, k = 0, one, 0
    while term:
        total += term
        k += 1
        term //= k
    return total >> guard


# ------------------------------------------------------------------ DH groups


@dataclass(frozen=True)
class DhGroup:
    name: str  # registry ref
    title: str
    rfc: str
    bits: int
    prime: int
    openssl_name: str | None


_HEX_BLOCK = r"((?:\s+[0-9A-F]{8}){4,})"


def _hex_after(text: str, start: int) -> int:
    match = re.compile(_HEX_BLOCK).search(text, start)
    if match is None:
        raise SystemExit("no hex block after offset")
    return int("".join(match.group(1).split()), 16)


def _closed_form_modp(bits: int, k: int) -> int:
    return (1 << bits) - (1 << (bits - 64)) - 1 + ((floor_scaled_pi(bits - 130) + k) << 64)


def _closed_form_ffdhe(bits: int, k: int) -> int:
    return (1 << bits) - (1 << (bits - 64)) + ((floor_scaled_e(bits - 130) + k) << 64) - 1


def parse_dh_groups() -> list[DhGroup]:
    root = _latest(_DH_ROOT)
    groups: list[DhGroup] = []

    modp_formula = re.compile(
        r"2\^(\d+) - 2 ?\^(\d+) - 1 \+ 2\^64 \* \{ \[2\^(\d+) pi\] \+ (\d+) \}"
    )
    for rfc in ("rfc2409", "rfc3526"):
        text = _strip_page_breaks((root / f"{rfc}.txt").read_text(encoding="utf-8"))
        for match in modp_formula.finditer(text):
            bits, low, scale, k = (int(g) for g in match.groups())
            if low != bits - 64 or scale != bits - 130:
                raise SystemExit(f"{rfc}: unexpected MODP formula shape {match.group(0)}")
            prime = _hex_after(text, match.end())
            if prime != _closed_form_modp(bits, k):
                raise SystemExit(f"{rfc}: {bits}-bit prime disagrees with its closed form")
            # The IKE group number, from the sentence that precedes the formula.
            preamble = text[max(0, match.start() - 600) : match.start()]
            ids = re.findall(r"assigned id (\d+)|using group (\d+) to designate", preamble)
            if not ids:
                raise SystemExit(f"{rfc}: no group id before the {bits}-bit formula")
            group_id = int(next(g for g in ids[-1] if g))
            groups.append(
                DhGroup(
                    name=f"modp-group-{group_id}",
                    title=f"{bits}-bit MODP group {group_id}",
                    rfc=rfc.upper().replace("RFC", "RFC "),
                    bits=bits,
                    prime=prime,
                    openssl_name=None if bits < 1536 else f"modp_{bits}",
                )
            )

    text = _strip_page_breaks((root / "rfc7919.txt").read_text(encoding="utf-8"))
    ffdhe_formula = re.compile(
        r"p = 2\^(\d+) - 2\^(\d+) \+ \{\[2\^(\d+) \* e\] \+ (\d+) ?\} \* 2\^64 - 1"
    )
    for match in ffdhe_formula.finditer(text):
        bits, low, scale, k = (int(g) for g in match.groups())
        if low != bits - 64 or scale != bits - 130:
            raise SystemExit(f"rfc7919: unexpected formula shape {match.group(0)}")
        anchor = text.index("The hexadecimal representation of p is:", match.end())
        prime = _hex_after(text, anchor)
        if prime != _closed_form_ffdhe(bits, k):
            raise SystemExit(f"rfc7919: ffdhe{bits} disagrees with its closed form")
        groups.append(
            DhGroup(
                name=f"ffdhe{bits}",
                title=f"ffdhe{bits}",
                rfc="RFC 7919",
                bits=bits,
                prime=prime,
                openssl_name=f"ffdhe{bits}",
            )
        )

    expected = {f"modp-group-{i}" for i in (1, 2, 5, 14, 15, 16, 17, 18)} | {
        f"ffdhe{b}" for b in (2048, 3072, 4096, 6144, 8192)
    }
    found = {g.name for g in groups}
    if found != expected:
        raise SystemExit(f"DH groups parsed {sorted(found)}, expected {sorted(expected)}")
    for group in groups:
        if group.prime.bit_length() != group.bits:
            raise SystemExit(f"{group.name}: prime is {group.prime.bit_length()} bits")
        if not _is_informative(group.prime) or not _is_informative((group.prime - 1) // 2):
            raise SystemExit(f"{group.name}: structured constant, see dossier 0012")
    return groups


def _is_informative(value: int) -> bool:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return sum(b not in (0x00, 0xFF) for b in raw) >= _MIN_INFORMATIVE_FRACTION * len(raw)


def oracle(groups: list[DhGroup]) -> int:
    import subprocess
    import tempfile

    from cryptography.hazmat.primitives.serialization import load_pem_parameters

    failures = 0
    for group in groups:
        if group.openssl_name is None:
            print(f"  {group.name}: OpenSSL no longer names it -- closed form only")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "p.pem"
            subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
                [  # noqa: S607 — the developer's openssl on PATH is the oracle
                    "openssl",
                    "genpkey",
                    "-genparam",
                    "-algorithm",
                    "DH",
                    "-pkeyopt",
                    f"group:{group.openssl_name}",
                    "-out",
                    str(out),
                ],
                check=True,
                capture_output=True,
            )
            numbers = load_pem_parameters(out.read_bytes()).parameter_numbers()
        ok = numbers.p == group.prime and numbers.g == 2
        failures += not ok
        print(f"  {group.name}: {'matches' if ok else 'DIFFERS FROM'} OpenSSL {group.openssl_name}")
    return 1 if failures else 0


# ------------------------------------------------------------------ Twofish


def _go_byte_arrays(text: str, name: str) -> list[int]:
    start = text.index(f"var {name} = ")
    end = text.index("\n}\n", start)
    return [int(v, 16) for v in re.findall(r"0x([0-9A-Fa-f]{1,2})\b", text[start:end])]


def _gf_mult(a: int, b: int, poly: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return result


@dataclass(frozen=True)
class TwofishTables:
    q0: bytes
    q1: bytes
    rs: bytes  # 4x8 row-major
    mds: tuple[bytes, bytes, bytes, bytes]  # column c composed with its q, LE 32-bit words


# The MDS matrix's distinct coefficients and field (Twofish paper section 4.2), as Go's
# `mdsColumnMult` and BC's `Mx_X`/`Mx_Y` both encode them. Rows of column words:
# word for column c, byte j (LE) = coefficient * y.
MDS_POLY = 0x169
RS_POLY = 0x14D
_MDS_COLUMNS = (
    (0x01, 0x5B, 0xEF, 0xEF),
    (0xEF, 0xEF, 0x5B, 0x01),
    (0x5B, 0xEF, 0x01, 0xEF),
    (0x5B, 0x01, 0xEF, 0x5B),
)
# Which q permutation feeds each column in the fixed-table layout (reference code,
# libtomcrypt `mds_tab`, capa's MDS1..MDS4): q1, q0, q1, q0.
_MDS_COLUMN_Q = (1, 0, 1, 0)


def derive_twofish() -> TwofishTables:
    root = _latest(_TWOFISH_ROOT)
    go_test = (root / "twofish_test.go").read_text(encoding="utf-8")
    go_src = (root / "twofish.go").read_text(encoding="utf-8")
    nibbles = _go_byte_arrays(go_test, "qbox")
    if len(nibbles) != 2 * 4 * 16 or any(v > 15 for v in nibbles):
        raise SystemExit("twofish_test.go: qbox is not 2x4x16 nibbles")
    t = [
        [nibbles[(qi * 4 + ti) * 16 : (qi * 4 + ti + 1) * 16] for ti in range(4)] for qi in range(2)
    ]
    for perms in t:
        for perm in perms:
            if sorted(perm) != list(range(16)):
                raise SystemExit("a Twofish t-table is not a permutation")

    def q(qi: int, x: int) -> int:
        a, b = x >> 4, x & 15
        for i in range(2):
            a1 = a ^ b
            b1 = (a ^ (((b << 3) | (b >> 1)) & 15) ^ ((a << 3) & 15)) & 15
            a, b = t[qi][2 * i][a1], t[qi][2 * i + 1][b1]
        return (b << 4) | a

    q0 = bytes(q(0, x) for x in range(256))
    q1 = bytes(q(1, x) for x in range(256))

    go_sbox = _go_byte_arrays(go_src, "sbox")
    if bytes(go_sbox[:256]) != q0 or bytes(go_sbox[256:]) != q1:
        raise SystemExit("derived q0/q1 disagree with Go's sbox")
    bc = (root / "TwofishEngine.java").read_text(encoding="utf-8")
    start = bc.index("private static final byte[][] P =")
    end = bc.index("};", bc.index("// p1", start))
    bc_bytes = [int(v, 16) for v in re.findall(r"\(byte\)\s*0x([0-9A-Fa-f]{2})", bc[start:end])]
    if bytes(bc_bytes) != q0 + q1:
        raise SystemExit("derived q0/q1 disagree with Bouncy Castle's P")

    rs = _go_byte_arrays(go_src, "rs")
    if len(rs) != 32:
        raise SystemExit("twofish.go: rs is not 4x8")
    polys = re.findall(r"(mds|rs)Polynomial\s*= 0x([0-9a-f]+)", go_src)
    if {name: int(value, 16) for name, value in polys} != {"mds": MDS_POLY, "rs": RS_POLY}:
        raise SystemExit("twofish.go field polynomials changed")

    mds = []
    for column, qi in zip(_MDS_COLUMNS, _MDS_COLUMN_Q, strict=True):
        table = q1 if qi else q0
        out = bytearray()
        for x in range(256):
            y = table[x]
            out += bytes(_gf_mult(y, coef, MDS_POLY) for coef in column)
        mds.append(bytes(out))
    return TwofishTables(q0, q1, bytes(rs), (mds[0], mds[1], mds[2], mds[3]))


def capa_cross_check(tables: TwofishTables) -> None:
    capa = sorted((REPO_ROOT / "vendor" / "capa-rules").iterdir())[-1]
    rule = (capa / "encrypt-data-using-twofish.yml").read_text(encoding="utf-8")
    prefixes = {
        name: bytes.fromhex(hexes)
        for hexes, name in re.findall(r"bytes: ([0-9A-F ]+) = (\w+)", rule)
    }
    expect = {
        "Q0": tables.q0,
        "Q1": tables.q1,
        "MDS1": tables.mds[0],
        "MDS2": tables.mds[1],
        "MDS3": tables.mds[2],
        "MDS4": tables.mds[3],
    }
    for name, full in expect.items():
        if not full.startswith(prefixes[name]):
            raise SystemExit(f"capa's Twofish {name} prefix disagrees with the derived table")


# ------------------------------------------------------------------ layouts


@dataclass(frozen=True)
class Layout:
    constant: str
    blob: bytes
    description: str


def twofish_layouts(tables: TwofishTables) -> list[Layout]:
    layouts = [
        Layout("TWOFISH_Q0", tables.q0, "Twofish q0 permutation, bytes"),
        Layout("TWOFISH_Q1", tables.q1, "Twofish q1 permutation, bytes"),
        Layout("TWOFISH_RS", tables.rs, "Twofish RS matrix (4x8, row-major)"),
    ]
    for i, table in enumerate(tables.mds):
        layouts.append(
            Layout(
                f"TWOFISH_MDS{i}_LE",
                table,
                f"Twofish MDS column {i} composed with q{_MDS_COLUMN_Q[i]}, 32-bit little-endian",
            )
        )
    return layouts


def _occurs(blob: bytes, data: bytes) -> bool:
    return blob in data


# Measured with `--corpus` (artifacts under corpus/build holding the layout). DH primes
# are scanned by N3b in big-endian and limb layouts, so for them the record is any of those.
_OBSERVED: dict[str, tuple[str, ...]] = {
    "TWOFISH_Q0": ("botan", "crypto++", "libgcrypt", "libtomcrypt", "nettle"),
    "TWOFISH_Q1": ("botan", "crypto++", "libgcrypt", "libtomcrypt", "nettle"),
    "TWOFISH_RS": ("libtomcrypt", "nettle"),
    "TWOFISH_MDS0_LE": ("botan", "crypto++", "libgcrypt"),
    "TWOFISH_MDS1_LE": ("botan", "crypto++", "libgcrypt"),
    "TWOFISH_MDS2_LE": ("botan", "crypto++", "libgcrypt"),
    "TWOFISH_MDS3_LE": ("botan", "crypto++", "libgcrypt"),
}


def _corpus_files() -> list[Path]:
    if not _CORPUS.is_dir():
        return []
    return sorted(
        p
        for p in _CORPUS.rglob("*")
        if p.is_file() and p.suffix not in {".json", ".txt", ".log"} and p.stat().st_size > 0
    )


def measure_corpus(groups: list[DhGroup], layouts: list[Layout]) -> int:
    files = _corpus_files()
    if not files:
        print(f"no corpus at {_CORPUS}")
        return 1
    patterns: dict[str, list[bytes]] = {layout.constant: [layout.blob] for layout in layouts}
    for group in groups:
        width = (group.prime.bit_length() + 7) // 8
        for label, value in (("p", group.prime), ("q", (group.prime - 1) // 2)):
            be = value.to_bytes(width, "big")
            patterns[f"{group.name}:{label}"] = [be, be[::-1]]
    seen: dict[str, set[str]] = {key: set() for key in patterns}
    for path in files:
        data = path.read_bytes()
        rel = path.relative_to(_CORPUS).parts
        lib = rel[0]
        for key, blobs in patterns.items():
            if any(blob in data for blob in blobs):
                seen[key].add(lib)
    for key in patterns:
        print(f"  {key}: {', '.join(sorted(seen[key])) or '-'}")
    return 0


# ------------------------------------------------------------------ render


def render(groups: list[DhGroup], layouts: list[Layout]) -> str:
    lines = [
        '"""Finite-field DH group primes and Twofish tables — GENERATED, do not edit.',
        "",
        "Regenerate with `scripts/generate_group_constants.py`; CI's `generated` job",
        "fails when the checked-in copy is stale. Dossier:",
        "`docs/research/0012-dh-groups-and-twofish-constants.md`.",
        "",
        "Each DH prime was parsed from the RFC's hex block and equals the closed form the",
        "same RFC states (computed from pi or e). Twofish q0/q1 were derived from the",
        "paper's t0..t3 and equal Go's and Bouncy Castle's tables; the MDS tables were",
        "computed over GF(2^8)/0x169; capa's prefixes of all six agree.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "# name -> (title, source, prime). Generator 2 for every group.",
        "DH_GROUP_PRIMES: dict[str, tuple[str, str, int]] = {",
    ]
    for group in groups:
        lines.append(f'    "{group.name}": (')
        lines.append(f'        "{group.title}",')
        lines.append(f'        "{group.rfc}",')
        hexed = f"{group.prime:x}"
        lines.append("        int(")
        lines.append("            (")
        for start in range(0, len(hexed), 80):
            lines.append(f'                "{hexed[start : start + 80]}"')
        lines.append("            ),")
        lines.append("            16,")
        lines.append("        ),")
        lines.append("    ),")
    lines.append("}")
    for layout in layouts:
        lines.append("")
        observed = ", ".join(_OBSERVED.get(layout.constant, ())) or "no corpus library yet"
        for text in (f"{layout.description}.", f"Seen in: {observed}."):
            lines += [f"# {part}" for part in textwrap.wrap(text, width=96)]
        hexed = layout.blob.hex()
        one_line = f'{layout.constant}: bytes = bytes.fromhex("{hexed}")'
        if len(one_line) <= 100:
            lines.append(one_line)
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
    parser.add_argument("--corpus", action="store_true", help="measure corpus occurrence")
    parser.add_argument("--oracle", action="store_true", help="compare with OpenSSL")
    args = parser.parse_args(argv)

    groups = parse_dh_groups()
    tables = derive_twofish()
    capa_cross_check(tables)
    layouts = twofish_layouts(tables)
    if args.oracle:
        return oracle(groups)
    if args.corpus:
        return measure_corpus(groups, layouts)
    rendered = render(groups, layouts)
    if args.check:
        current = _OUTPUT.read_text(encoding="utf-8") if _OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{_OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{_OUTPUT.relative_to(REPO_ROOT)} is up to date")
        return 0
    _OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {_OUTPUT.relative_to(REPO_ROOT)}: {len(groups)} groups, {len(layouts)} layouts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
