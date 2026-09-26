#!/usr/bin/env python3
"""Phase M — how much of what we find can we actually point at?

The gate for everything after L3 (see
`docs/plans/localization-first-native-tiers.md`). The objective is not "does
this artifact contain cryptography" but "where is it, so it can be migrated",
and the phases L1-L3 exist to close that gap without a disassembler. This
measures how far they got, per artifact class, so the decision about Ghidra is
made against a number rather than an intuition.

Read it as: the **residue** — findings with no function and no cross-reference,
in artifact classes where no cheaper route exists — is N1's real scope. If the
residue is small, N1 is an optional enrichment step rather than a tier, which
is the open question `docs/plans/native-tiers-n1-n4-n5-n6.md` raised about
making a JVM a deployment dependency.

    python scripts/localization_report.py [--markdown]
"""

from __future__ import annotations

import argparse
import collections
import logging
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

import cbom_binary_scanner as scanner  # noqa: E402

_CORPUS = REPO_ROOT / "corpus" / "build"


@dataclass
class Bucket:
    artifacts: int = 0
    records: int = 0
    placed: int = 0
    named: int = 0
    referenced: int = 0

    def add(self, other: Bucket) -> None:
        self.artifacts += other.artifacts
        self.records += other.records
        self.placed += other.placed
        self.named += other.named
        self.referenced += other.referenced


def _classify(path: Path) -> str:
    """Artifact classes that differ in which localization routes are available.

    The split is by *what the container offers*, not by file extension: a
    stripped archive has sections but no symbols, so it can reach L1 and never
    L2, and lumping it with an unstripped one would hide exactly the residue
    this report exists to size.
    """
    name = path.name
    if name.endswith(".stripped.a"):
        return "ELF archive, stripped"
    if name.endswith(".a"):
        return "ELF archive, unstripped"
    if name.endswith((".exe", ".dll")):
        return "PE"
    if name.endswith(".dylib"):
        return "Mach-O"
    if name.endswith((".so",)):
        return "ELF shared object"
    return "other"


def _measure(path: Path) -> Bucket:
    logger = logging.getLogger("localization")
    result = scanner.scan(path, logger=logger, temp_dir_factory=tempfile.TemporaryDirectory)
    bucket = Bucket(artifacts=1, records=len(result.evidence))
    for record in result.evidence:
        location = record.location
        if location.section is not None or location.address is not None:
            bucket.placed += 1
        if location.function is not None:
            bucket.named += 1
        if location.referenced_by:
            bucket.referenced += 1
    return bucket


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--limit", type=int, default=0, help="artifacts per class (0 = all)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.ERROR)

    if not _CORPUS.is_dir():
        raise SystemExit(f"no corpus at {_CORPUS} — run `make corpus` first")

    candidates: list[Path] = sorted(
        p for p in _CORPUS.rglob("*") if p.is_file() and p.suffix in (".a", ".so", ".dylib", ".exe")
    )
    per_class: dict[str, Bucket] = collections.defaultdict(Bucket)
    seen: collections.Counter[str] = collections.Counter()

    for path in candidates:
        label = _classify(path)
        if args.limit and seen[label] >= args.limit:
            continue
        seen[label] += 1
        try:
            per_class[label].add(_measure(path))
        except Exception as error:
            print(f"  ! {path.relative_to(_CORPUS)}: {error}", file=sys.stderr)

    rows = []
    total = Bucket()
    for label in sorted(per_class):
        bucket = per_class[label]
        total.add(bucket)
        rows.append((label, bucket))
    rows.append(("ALL", total))

    def pct(part: int, whole: int) -> str:
        return f"{100 * part / whole:.1f}%" if whole else "-"

    if args.markdown:
        print("| Artifact class | Artifacts | Findings | Placed (L1) | Named (L2) | Xref (L3) |")
        print("|---|--:|--:|--:|--:|--:|")
        for label, b in rows:
            print(
                f"| {label} | {b.artifacts} | {b.records} | {pct(b.placed, b.records)} "
                f"| {pct(b.named, b.records)} | {pct(b.referenced, b.records)} |"
            )
    else:
        header = (
            f"{'ARTIFACT CLASS':<26}{'ARTS':>6}{'FINDINGS':>10}{'PLACED':>9}{'NAMED':>9}{'XREF':>8}"
        )
        print(header)
        print("-" * len(header))
        for label, b in rows:
            print(
                f"{label:<26}{b.artifacts:>6}{b.records:>10}"
                f"{pct(b.placed, b.records):>9}{pct(b.named, b.records):>9}"
                f"{pct(b.referenced, b.records):>8}"
            )

    unnamed = total.records - total.named
    print()
    print(
        f"Residue: {unnamed} of {total.records} findings ({pct(unnamed, total.records)}) carry no "
        "function name."
    )
    print(
        "That residue, restricted to classes with no cheaper route left, is N1's scope.\n"
        "A stripped archive has no symbol table and no relocations, so it is the\n"
        "honest candidate; an unstripped one reaching this line is a gap in L2/L3,\n"
        "not a reason to start a disassembler."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
