"""Print the pclntab (function table) of a Go binary: address, size and name of every function.

    python scripts/dump_pclntab.py <go_binary> [--grep crypto/] [--csv out.csv]

Uses the scanner's own parser (native/go_pclntab.py), so it shows exactly what the scanner reads.
Works on stripped binaries (-ldflags="-s -w"), ELF / PE / Mach-O, Go 1.2 and later.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from cbom_binary_scanner._internal.native.go_pclntab import (
    build_function_index,
    find_pclntab,
    iter_function_names,
)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("binary")
    ap.add_argument(
        "--grep", help="only functions whose name matches this regex (e.g. 'crypto/|x/crypto')"
    )
    ap.add_argument("--csv", help="also write the table to this CSV file")
    a = ap.parse_args()

    data = Path(a.binary).read_bytes()
    header = find_pclntab(data)
    if header is None:
        print(
            "no pclntab found: not a Go binary, or obfuscated/packed (garble, UPX)", file=sys.stderr
        )
        return 1

    index = build_function_index(data, header)
    if index is not None:
        funcs = index.functions
        ends = [f.address for f in funcs[1:]] + [index.text_end]
        rows: list[tuple[int | None, int | None, str]] = [
            (f.address, end - f.address, f.name) for f, end in zip(funcs, ends, strict=True)
        ]
    else:  # names readable, addresses not
        rows = [(None, None, name) for name in iter_function_names(data, header)]

    print(
        f"# pclntab at file offset 0x{header.offset:x}  format {header.go_version}  "
        f"ptrsize {header.ptr_size}  {'little' if header.little_endian else 'big'}-endian  "
        f"{header.nfunc} functions",
        file=sys.stderr,
    )
    if index is None:
        print("# function addresses could not be recovered; names only", file=sys.stderr)
    elif not index.addresses_are_absolute:
        print(
            "# addresses are offsets from the start of .text (no text base in this build)",
            file=sys.stderr,
        )

    pattern = re.compile(a.grep) if a.grep else None
    shown = [r for r in rows if pattern is None or pattern.search(r[2])]

    print(f"{'address':>18}  {'size':>8}  name")
    for addr, size, name in shown:
        shown_addr = "" if addr is None else f"0x{addr:x}"
        shown_size = "" if size is None else size
        print(f"{shown_addr:>18}  {shown_size:>8}  {name}")
    print(f"# {len(shown)} of {len(rows)} functions shown", file=sys.stderr)

    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["address", "size", "name"])
            w.writerows((None if ad is None else f"0x{ad:x}", sz, nm) for ad, sz, nm in shown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
