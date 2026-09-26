"""Generates `x1/capa_constants_generated.py` from vendored capa rules.

Phase D of `docs/plans/x1-knowledge-base-expansion.md`, scoped by
`docs/plans/phase-c-d-research-dossier.md`.

**Most of capa is not importable here, and that is a measurement, not a
guess.** Of 51 rules in capa's crypto namespaces, 39 are written against
instruction mnemonics, immediate values and basic-block structure — features
belonging to the N4 tier this project has not built. Only the rules carrying
`bytes:` tables have a consumer today (N3, via `FixedByteMarker`).

**Every table here was then checked against real binaries before it shipped**,
which is this project's standing rule for constants and which changed what
gets emitted: of the seven vendored rules carrying byte tables, three have
tables that occur in the corpus and four do not. Skipjack's FTable,
Sosemanuk's `mul_a`, Twofish's Q-tables and the RSA key-blob header appear in
**none** of the 81 corpus artifacts, so they are not emitted — a correct
constant that no build contains is a false negative wearing a clean scan.

What is emitted, with where it was found:

| Rule | Table | Bytes | Found in |
|---|---|--:|---|
| blowfish | `ps` + 4 S-boxes | 72, 171x4 | OpenSSL |
| camellia | `calccrypto_sbox` | 256 | mbedTLS |
| camellia | `sigma1`..`sigma6` | 8 each | OpenSSL |
| des | `SP1`..`SP8` | 256 each | mbedTLS |

The DES set is the interesting one. This project already measured that FIPS
46-3's published S-boxes appear in 0 of 84 artifacts, shipped OpenSSL's
P-composed `DES_SPtrans` instead, and recorded that "mbedTLS keeps its own
SB1..SB8 and does not match ... so its DES is found through symbols". These
are those tables. The documented negative is closed by an independent source
rather than by re-deriving anything.

    python scripts/generate_capa_constants.py            # regenerate
    python scripts/generate_capa_constants.py --check    # fail if stale
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_ROOT = REPO_ROOT / "vendor" / "capa-rules"
OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "capa_constants_generated.py"
)

# (rule stem, table description, the library the corpus check found it in).
# Curated from the measurement in this module's docstring rather than
# emitting every table, so that adding one is a deliberate act with a
# recorded corpus result behind it.
_CONFIRMED: tuple[tuple[str, str, str], ...] = (
    ("encrypt-data-using-blowfish", "ps", "OpenSSL"),
    ("encrypt-data-using-blowfish", "ks0 sbox1", "OpenSSL"),
    ("encrypt-data-using-blowfish", "ks1 sbox2", "OpenSSL"),
    ("encrypt-data-using-blowfish", "ks2 sbox3", "OpenSSL"),
    ("encrypt-data-using-blowfish", "ks3 sbox4", "OpenSSL"),
    ("encrypt-data-using-camellia", "calccrypto_sbox", "mbedTLS"),
    *(("encrypt-data-using-des", f"SP{i}", "mbedTLS") for i in range(1, 9)),
)

_BYTES_FEATURE = re.compile(
    r"^\s*-\s*bytes:\s*([0-9A-Fa-f][0-9A-Fa-f ]{14,}?)\s*(?:=\s*(.*))?$", re.M
)
_RULE_NAME = re.compile(r"^\s*name:\s*(.+)$", re.M)


def latest_snapshot() -> Path:
    if not VENDOR_ROOT.is_dir():
        raise SystemExit(f"no vendored snapshot under {VENDOR_ROOT}; run scripts/vendor_fetch.py")
    dated = sorted(p for p in VENDOR_ROOT.iterdir() if p.is_dir())
    if not dated:
        raise SystemExit(f"no dated snapshot under {VENDOR_ROOT}")
    return dated[-1]


def parse_rule(text: str) -> tuple[str, dict[str, bytes]]:
    name_match = _RULE_NAME.search(text)
    rule_name = name_match.group(1).strip() if name_match else "unknown"
    tables: dict[str, bytes] = {}
    for match in _BYTES_FEATURE.finditer(text.split("features:", 1)[-1]):
        description = (match.group(2) or "").strip()
        if not description:
            continue
        tables[description] = bytes.fromhex(match.group(1).replace(" ", ""))
    return rule_name, tables


def collect(snapshot: Path) -> list[tuple[str, str, str, str, bytes]]:
    """(constant identifier, rule stem, upstream rule name, library, bytes)."""
    parsed: dict[str, tuple[str, dict[str, bytes]]] = {}
    out: list[tuple[str, str, str, str, bytes]] = []
    for stem, description, library in _CONFIRMED:
        if stem not in parsed:
            path = snapshot / f"{stem}.yml"
            if not path.is_file():
                raise SystemExit(f"vendored rule missing: {path}")
            parsed[stem] = parse_rule(path.read_text(encoding="utf-8"))
        rule_name, tables = parsed[stem]
        if description not in tables:
            # Loud, not lenient: an upstream edit that renamed or dropped a
            # table must fail generation rather than silently shrink the
            # knowledge base, which would read as a clean scan afterwards.
            raise SystemExit(
                f"{stem}: vendored rule no longer carries a table named {description!r}"
            )
        identifier = re.sub(r"[^A-Z0-9]+", "_", f"{stem}_{description}".upper()).strip("_")
        out.append((identifier, stem, rule_name, library, tables[description]))
    return out


def render(entries: list[tuple[str, str, str, str, bytes]], snapshot: Path) -> str:
    label = f"vendor/capa-rules/{snapshot.name}"
    lines = [
        '"""Cryptographic constant tables imported from capa rules — GENERATED.',
        "",
        f"Source: {label}/*.yml (mandiant/capa-rules, Apache-2.0), extracted by",
        "`scripts/generate_capa_constants.py`. Do not edit by hand.",
        "",
        "Only tables confirmed present in this project's own corpus are emitted;",
        "see the generator's docstring for the four that were measured and rejected.",
        "Each constant names the upstream rule it came from, which is both the",
        "attribution the licence expects and the way a surprising match is traced.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
    ]
    for identifier, stem, rule_name, library, blob in entries:
        # Rendered as wrapped hex rather than a bytes repr, matching
        # `des_tables_generated.py`: a 256-byte repr is one unreadable line
        # that also breaks the line-length gate.
        hexed = blob.hex()
        chunks = [hexed[i : i + 96] for i in range(0, len(hexed), 96)]
        lines += [
            f"# capa rule {rule_name!r} ({stem}.yml); found in {library} builds",
            f"{identifier}: bytes = bytes.fromhex(",
            *(f'    "{chunk}"' for chunk in chunks),
            ")",
            "",
        ]
    lines += [
        "# Constant identifier -> the upstream capa rule that supplied it.",
        "CAPA_SOURCES: dict[str, str] = {",
    ]
    lines += [
        f"    {identifier!r}: {rule_name!r}," for identifier, _s, rule_name, _l, _b in entries
    ]
    lines += ["}", ""]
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

    snapshot = latest_snapshot()
    entries = collect(snapshot)
    rendered = ruff_format(render(entries, snapshot))

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date ({len(entries)} constants)")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    total = sum(len(blob) for *_rest, blob in entries)
    print(
        f"wrote {OUTPUT.relative_to(REPO_ROOT)}: {len(entries)} corpus-confirmed "
        f"constants, {total} bytes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
