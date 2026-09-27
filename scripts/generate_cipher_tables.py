#!/usr/bin/env python3
"""Extracts cipher S-box tables from the corpus by symbol — GENERATES
`x1/cipher_tables_generated.py`.

**Why extract rather than transcribe.** The stripped-recall gap needs byte
markers, because a marker matches where a symbol has been removed. SM4's,
ARIA's and CAST5's S-boxes are published tables, and the obvious move is to
type them in from the standard — which is exactly what this project's
constant standard forbids: *"nothing is hand-typed hex trusted from memory
alone"*. They are also not cleanly derivable the way the AES S-box is.

Phase L2 supplies a third route. These tables are *named symbols* in real
builds, so the bytes can be lifted out of a compiled artifact and then
verified independently. That is stronger than transcription: the value comes
from a build the scanner will actually meet, and the check is arithmetic
rather than proofreading.

**Every table is verified before it is emitted**, and one was rejected by
that check:

- A 256-byte S-box must be a *bijection*. A transcription error or a
  misresolved symbol almost always breaks that, and all three 256-byte
  candidates here pass it.
- **ARIA's S1 is byte-identical to the AES S-box.** Confirmed against this
  project's own algebraic `compute_aes_sbox`, not by eye. Emitting it as an
  ARIA marker would make every AES implementation in the corpus report ARIA,
  which is the same shape of error as D14's post-quantum false positives. It
  is rejected here, and the rejection is the point of running the check.
- A table that appears in no corpus artifact is not emitted: a correct
  constant no build contains is a false negative wearing a clean scan. The
  same rule `generate_capa_constants.py` applies.

    python scripts/generate_cipher_tables.py            # write
    python scripts/generate_cipher_tables.py --check    # CI staleness gate
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.native.placement import _sections_elf  # noqa: E402
from cbom_binary_scanner._internal.native.symbols import symbols_of  # noqa: E402
from cbom_binary_scanner._internal.x1.derivations import compute_aes_sbox  # noqa: E402

_CORPUS = REPO_ROOT / "corpus" / "build"
_OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "cipher_tables_generated.py"
)


@dataclass(frozen=True)
class Wanted:
    symbol: str
    constant: str
    size: int
    description: str
    bijection: bool


_WANTED = (
    Wanted("SM4_S", "SM4_SBOX", 256, "SM4's S-box (GB/T 32907-2016)", True),
    Wanted("aria_sb2", "ARIA_SB2", 256, "ARIA's S2 box (RFC 5794)", True),
    Wanted("CAST_S_table0", "CAST5_S_TABLE0", 1024, "CAST5 S-box 0 (RFC 2144)", False),
    Wanted("CAST_S_table1", "CAST5_S_TABLE1", 1024, "CAST5 S-box 1 (RFC 2144)", False),
    Wanted("CAST_S_table2", "CAST5_S_TABLE2", 1024, "CAST5 S-box 2 (RFC 2144)", False),
    Wanted("CAST_S_table3", "CAST5_S_TABLE3", 1024, "CAST5 S-box 3 (RFC 2144)", False),
    # Listed on purpose even though it is never emitted: the AES-collision
    # check below is what rejects it, so the property stays live and tested
    # rather than surviving as a comment somebody later deletes.
    Wanted("aria_sb1", "ARIA_SB1", 256, "ARIA's S1 box (RFC 5794)", True),
)


def _tables_in(path: Path) -> dict[str, bytes]:
    """Every wanted table defined in this archive, by symbol."""
    data = path.read_bytes()
    by_size = {w.symbol: w.size for w in _WANTED}
    found: dict[str, bytes] = {}
    if not data.startswith(b"!<arch>\n"):
        return found
    cursor = 8
    while cursor + 60 <= len(data):
        header = data[cursor : cursor + 60]
        try:
            size = int(header[48:58].decode("ascii", "replace").strip() or "0")
        except ValueError:
            break
        body = cursor + 60
        sections, _ = _sections_elf(data, body)
        for symbol in symbols_of(data, body) if sections else ():
            if by_size.get(symbol.name) != symbol.size:
                continue
            if symbol.section_index >= len(sections):
                continue
            start = sections[symbol.section_index].file_offset + symbol.value
            blob = data[start : start + symbol.size]
            if len(blob) == symbol.size:
                found.setdefault(symbol.name, blob)
        cursor = body + size + (size % 2)
    return found


def collect() -> tuple[dict[str, bytes], list[str]]:
    """(constant name -> bytes, notes about what was rejected and why)."""
    if not _CORPUS.is_dir():
        raise SystemExit(f"no corpus at {_CORPUS} — run `make corpus` first")

    harvested: dict[str, list[bytes]] = {}
    for path in sorted(_CORPUS.rglob("*.a")):
        if path.name.endswith(".stripped.a"):
            continue  # a stripped archive has no symbols to find them by
        for symbol, blob in _tables_in(path).items():
            harvested.setdefault(symbol, []).append(blob)

    aes_sbox = bytes(compute_aes_sbox())
    emitted: dict[str, bytes] = {}
    notes: list[str] = []

    for want in _WANTED:
        blobs = harvested.get(want.symbol, [])
        if not blobs:
            notes.append(f"{want.symbol}: absent from every corpus artifact — not emitted")
            continue
        distinct = {bytes(b) for b in blobs}
        if len(distinct) != 1:
            notes.append(
                f"{want.symbol}: {len(distinct)} different values across builds — "
                "not emitted, an implementation-specific table needs its own decision"
            )
            continue
        blob = next(iter(distinct))
        if want.bijection and len(set(blob)) != 256:
            notes.append(f"{want.symbol}: not a permutation of 0..255 — not emitted")
            continue
        if blob == aes_sbox:
            notes.append(
                f"{want.symbol}: byte-identical to the AES S-box — not emitted, it would "
                "make every AES build report this algorithm"
            )
            continue
        emitted[want.constant] = blob
    return emitted, notes


def render(tables: dict[str, bytes], notes: list[str]) -> str:
    by_constant = {w.constant: w for w in _WANTED}
    lines = [
        '"""Cipher S-box tables lifted from real builds — GENERATED, do not edit.',
        "",
        "Regenerate with `scripts/generate_cipher_tables.py`; CI's `generated` job",
        "fails when the checked-in copy is stale.",
        "",
        "Each table was read out of a compiled corpus artifact by symbol name (the",
        "route Phase L2 opened) rather than transcribed from its standard, and then",
        "verified: 256-byte boxes must be a permutation of 0..255, and nothing may",
        "be byte-identical to the AES S-box.",
        "",
        "Rejected by those checks, recorded so an absence reads as a decision:",
    ]
    import textwrap

    for note in notes or ["nothing"]:
        wrapped = textwrap.wrap(note, width=94, subsequent_indent="  ")
        lines += [f"- {wrapped[0]}", *wrapped[1:]]
    lines += ['"""', "", "from __future__ import annotations"]

    for constant, blob in tables.items():
        want = by_constant[constant]
        lines.append("")
        lines.append(f"# {want.description}; {len(blob)} bytes, from symbol `{want.symbol}`.")
        lines.append(f"{constant}: bytes = bytes.fromhex(")
        hexed = blob.hex()
        for start in range(0, len(hexed), 96):
            lines.append(f'    "{hexed[start : start + 96]}"')
        lines.append(")")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the file is stale")
    args = parser.parse_args(argv)

    tables, notes = collect()
    rendered = render(tables, notes)

    if args.check:
        current = _OUTPUT.read_text(encoding="utf-8") if _OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{_OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{_OUTPUT.relative_to(REPO_ROOT)} is up to date")
        return 0

    _OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {_OUTPUT.relative_to(REPO_ROOT)}: {len(tables)} tables")
    for note in notes:
        print(f"  rejected — {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
