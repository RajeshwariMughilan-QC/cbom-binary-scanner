"""Generate `x1/des_tables_generated.py` from two vendored DES sources.

- OpenSSL `DES_SPtrans` (`vendor/openssl-des-spr`, Apache-2.0): S-boxes
  combined with P, 8 x 64 words. Found in OpenSSL/BoringSSL builds; the plain
  S-boxes appeared in none of 84 corpus artifacts.
- FIPS 46-3 S-boxes (`vendor/go-crypto-des`, BSD-3-Clause): Go keeps them as
  published, so every Go binary that links DES carries these 512 bytes.

Before writing, DES is run on Go's tables against every NIST SP 800-17 ECB
known answer (`vendor/nist-cavp-tdes-kat`). That suite touches every S-box
entry, so any wrong entry fails (tests/_internal/x1/test_des_tables.py checks this).

    python scripts/generate_des_tables.py            # regenerate
    python scripts/generate_des_tables.py --check    # fail if stale
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OPENSSL_ROOT = REPO_ROOT / "vendor" / "openssl-des-spr"
GO_ROOT = REPO_ROOT / "vendor" / "go-crypto-des"
OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "des_tables_generated.py"

_TABLE_COUNT = 8
_ENTRIES_PER_TABLE = 64
_WORD_PATTERN = re.compile(r"0x([0-9a-fA-F]{8})")

# Every table const.go must yield, with its entry count (FIPS 46-3 sizes).
_GO_TABLES = {
    "initialPermutation": 64,
    "finalPermutation": 64,
    "expansionFunction": 48,
    "permutationFunction": 32,
    "permutedChoice1": 56,
    "permutedChoice2": 48,
    "sBoxes": 8 * 4 * 16,
    "ksRotations": 16,
}

KAT_ROOT = REPO_ROOT / "vendor" / "nist-cavp-tdes-kat"
# NIST SP 800-17's ECB known-answer sets, as CAVP distributes them.
_KAT_FILES = (
    "TECBvartext.rsp",
    "TECBvarkey.rsp",
    "TECBpermop.rsp",
    "TECBinvperm.rsp",
    "TECBsubtab.rsp",
)
_KAT_FIELD = re.compile(r"^(KEYs|KEY1|KEY2|KEY3|PLAINTEXT|CIPHERTEXT) = ([0-9a-fA-F]{16})$")


def latest_snapshot(root: Path) -> Path:
    if not root.is_dir():
        msg = f"no vendored snapshot under {root}; run scripts/vendor_fetch.py"
        raise SystemExit(msg)
    dated = sorted(p for p in root.iterdir() if p.is_dir())
    if not dated:
        msg = f"no dated snapshot under {root}"
        raise SystemExit(msg)
    return dated[-1]


def parse_sptrans(text: str) -> list[list[int]]:
    words = [int(match, 16) for match in _WORD_PATTERN.findall(text)]
    expected = _TABLE_COUNT * _ENTRIES_PER_TABLE
    if len(words) != expected:
        # Loud rather than lenient, same rule as the OID parser: a partial
        # table would still look like a plausible marker and would silently
        # never match.
        msg = f"expected {expected} words in spr.h, parsed {len(words)}"
        raise SystemExit(msg)
    return [
        words[i * _ENTRIES_PER_TABLE : (i + 1) * _ENTRIES_PER_TABLE] for i in range(_TABLE_COUNT)
    ]


def parse_go_tables(text: str) -> dict[str, list[int]]:
    """Each `var name = [..]T{ ... }` table in const.go, flattened; comments removed first."""
    code = re.sub(r"//[^\n]*", "", text)
    tables = {}
    for name, size in _GO_TABLES.items():
        match = re.search(rf"\bvar {name} = [^{{]*\{{", code)
        if match is None:
            msg = f"const.go has no table {name}"
            raise SystemExit(msg)
        depth, end = 1, match.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(code[end], 0)
            end += 1
        values = [int(v) for v in re.findall(r"\d+", code[match.end() : end])]
        if len(values) != size:
            msg = f"expected {size} entries in {name}, parsed {len(values)}"
            raise SystemExit(msg)
        tables[name] = values
    return tables


def _permute(block: int, table: list[int]) -> int:
    """Go's `permuteBlock`: entry n picks source bit n (from the LSB); output fills from the MSB."""
    out = 0
    for position, bit in enumerate(table):
        out |= ((block >> bit) & 1) << (len(table) - 1 - position)
    return out


def des_encrypt(tables: dict[str, list[int]], key: int, block: int) -> int:
    """Full FIPS 46-3 DES over the vendored tables, so any wrong entry changes the output."""
    sboxes = tables["sBoxes"]
    cd = _permute(key, tables["permutedChoice1"])
    c, d = cd >> 28, cd & 0xFFFFFFF
    subkeys = []
    for shift in tables["ksRotations"]:
        c = ((c << shift) | (c >> (28 - shift))) & 0xFFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0xFFFFFFF
        subkeys.append(_permute((c << 28) | d, tables["permutedChoice2"]))

    permuted = _permute(block, tables["initialPermutation"])
    left, right = permuted >> 32, permuted & 0xFFFFFFFF
    for subkey in subkeys:
        mixed = _permute(right, tables["expansionFunction"]) ^ subkey
        substituted = 0
        for box in range(8):
            six = (mixed >> (42 - 6 * box)) & 0x3F
            row = ((six >> 4) & 0b10) | (six & 1)
            column = (six >> 1) & 0xF
            substituted = (substituted << 4) | sboxes[box * 64 + row * 16 + column]
        left, right = right, left ^ _permute(substituted, tables["permutationFunction"])
    return _permute((right << 32) | left, tables["finalPermutation"])


def parse_known_answers(text: str) -> list[tuple[int, int, int]]:
    """`(key, plaintext, ciphertext)` for each single-DES record in a CAVP `.rsp` file.

    Single DES means `KEYs`, or `KEY1`-`KEY3` all equal. Decrypt records count too."""
    vectors, record = [], {}
    for line in [*text.splitlines(), ""]:
        match = _KAT_FIELD.match(line.strip())
        if match:
            record[match.group(1)] = int(match.group(2), 16)
            continue
        if line.strip():
            continue
        keys = {record[k] for k in ("KEYs", "KEY1", "KEY2", "KEY3") if k in record}
        if len(keys) == 1 and "PLAINTEXT" in record and "CIPHERTEXT" in record:
            vectors.append((keys.pop(), record["PLAINTEXT"], record["CIPHERTEXT"]))
        record = {}
    return vectors


def verify_known_answers(tables: dict[str, list[int]], vectors: list[tuple[int, int, int]]) -> None:
    for key, plaintext, expected in vectors:
        got = des_encrypt(tables, key, plaintext)
        if got != expected:
            msg = (
                f"vendored DES tables fail NIST SP 800-17: key {key:016X} plaintext "
                f"{plaintext:016X} gave {got:016X}, expected {expected:016X}"
            )
            raise SystemExit(msg)


def _hex_lines(name: str, blob: bytes) -> list[str]:
    lines = [f"{name}: bytes = bytes.fromhex("]
    hex_text = blob.hex()
    for start in range(0, len(hex_text), 96):
        lines.append(f'    "{hex_text[start : start + 96]}"')
    lines.append(")")
    return lines


def render(sptrans: list[list[int]], openssl: Path, sboxes: list[int], go: Path) -> str:
    openssl_label = f"vendor/openssl-des-spr/{openssl.name}/spr.h"
    go_label = f"vendor/go-crypto-des/{go.name}/const.go"
    sptrans_blob = b"".join(word.to_bytes(4, "little") for table in sptrans for word in table)
    lines = [
        '"""DES constants as implementations store them — GENERATED, do not edit by hand.',
        "",
        "Regenerated by `scripts/generate_des_tables.py` from two vendored sources.",
        "",
        "`DES_SPTRANS_OPENSSL_LE` is OpenSSL's 8 x 64 x 32-bit `DES_SPtrans` table",
        f"({openssl_label}, Apache-2.0) as stored in a compiled little-endian binary:",
        "2,048 bytes. It folds the S-boxes together with the P permutation, so a match",
        "proves an OpenSSL-family DES core (verified present in OpenSSL and BoringSSL",
        "builds) — a narrower and more honest claim than 'DES'.",
        "",
        "`DES_SBOXES_FIPS46_3` is FIPS 46-3's eight S-boxes in the standard's own",
        "layout — box, row, column, one byte per entry: 512 bytes. Taken from Go's",
        f"crypto/des ({go_label}, BSD-3-Clause), which keeps them as published,",
        "and verified by running DES on that file's tables against NIST SP 800-17",
        "known answers before this file was written.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f'SOURCE = "{openssl_label}"',
        f'FIPS_SBOX_SOURCE = "{go_label}"',
        "",
        *_hex_lines("DES_SPTRANS_OPENSSL_LE", sptrans_blob),
        "",
        *_hex_lines("DES_SBOXES_FIPS46_3", bytes(sboxes)),
        "",
    ]
    return "\n".join(lines)


def ruff_format(source: str) -> str:
    try:
        completed = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
            input=source.encode("utf-8"),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return source
    return completed.stdout.decode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the file is up to date")
    args = parser.parse_args(argv)

    openssl = latest_snapshot(OPENSSL_ROOT)
    sptrans = parse_sptrans((openssl / "spr.h").read_text(encoding="utf-8", errors="replace"))
    go = latest_snapshot(GO_ROOT)
    tables = parse_go_tables((go / "const.go").read_text(encoding="utf-8"))
    kat = latest_snapshot(KAT_ROOT)
    vectors = [
        vector
        for name in _KAT_FILES
        for vector in parse_known_answers((kat / name).read_text(encoding="utf-8"))
    ]
    verify_known_answers(tables, vectors)
    rendered = ruff_format(render(sptrans, openssl, tables["sBoxes"], go))

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(
        f"wrote {OUTPUT.relative_to(REPO_ROOT)}: DES_SPtrans 2048 bytes, "
        f"FIPS 46-3 S-boxes 512 bytes ({len(vectors)} NIST SP 800-17 known answers pass)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
