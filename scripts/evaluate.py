#!/usr/bin/env python3
"""X3 — the evaluation harness. What does the scanner actually find?

The project has never had an accuracy number of its own. `scorecard.py` says
why, and it is right: *"a library's documentation describes its API surface,
not which constants survive `-O2` into a stripped archive"*, so it measures
baseline diffs instead of recall. A diff catches regressions; it cannot say
how good the scanner is.

**The way through is to stop looking for an external list and derive ground
truth from the artifact.** For an *unstripped* build, the symbol table is an
authoritative inventory of what was compiled in: `AES_encrypt` present means
AES is there, and no `mlkem`/`kyber` symbol among 8,075 means ML-KEM is not.
That second argument is what proved six confident PQC detections false (D14),
and it held.

Then the corpus does the rest. It builds every library **stripped and
unstripped from identical source**, so:

    ground truth  <- the unstripped member's symbol table
    measurement   -> run detection against the stripped twin

Same code, same compiler, same flags, symbols removed. Recall on the stripped
twin is the number that matters, because that is the artifact a customer ships.

**Read the number with these limits, which are real.**

- Symbol-derived truth **undercounts**. An inlined or fully-internal primitive
  leaves no symbol, so it is absent from the denominator even though it is in
  the binary. Recall against this truth is therefore optimistic about coverage
  of *nameable* algorithms and silent about unnameable ones.
- It says what is **compiled in**, not what is reachable. That is a different
  question and M6 answers it.
- Matching a symbol token to a registry ref is a normalisation, not an
  identity: `sha256` and `sha-256` are the same algorithm under different
  spellings, and `ml_kem` covers `ml-kem-768`. The rule is stated in
  `_matches` and is deliberately generous, because a strict rule would report
  spelling differences as misses and bury the real ones.

The miss list is the point. An aggregate percentage hides which algorithms are
invisible; the names are the work queue.

    python scripts/evaluate.py                 # summary + misses
    python scripts/evaluate.py --markdown
    python scripts/evaluate.py --library openssl
"""

from __future__ import annotations

import argparse
import collections
import logging
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import harvest_symbols as harvest  # noqa: E402

import cbom_binary_scanner as scanner  # noqa: E402
from cbom_binary_scanner._internal.native.ar_archive import read_symbols  # noqa: E402

_CORPUS = REPO_ROOT / "corpus" / "build"

# Symbol tokens that name an API surface rather than an algorithm, and so
# cannot be ground truth for one. `cipher` says a cipher is used, not which.
_NOT_AN_ALGORITHM = frozenset({"dh", "cipher", "hmac"})


@dataclass
class Case:
    library: str
    config: str
    truth: set[str]
    found_unstripped: set[str] = field(default_factory=set)
    found_stripped: set[str] = field(default_factory=set)
    has_stripped: bool = False


def _canonical(name: str) -> str:
    """`sha-256`, `sha256` and `SHA_256` all reduce to the same key."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


# Compound profiles whose registry_ref does not contain the truth token as a
# prefix. `chacha20-poly1305` detects Poly1305, but neither canonical form is a
# prefix of the other, so the harness scored it a miss in all 48 builds and the
# recall number was understated by that much. An explicit table beats a cleverer
# rule: a substring rule would have credited `ml-dsa-44` with detecting `dsa`,
# which is the D1 defect in a different costume.
_ALIASES: dict[str, frozenset[str]] = {
    "poly1305": frozenset({"chacha20-poly1305"}),
}


def _matches(truth_token: str, found_ref: str) -> bool:
    """Whether a detection satisfies a ground-truth token.

    Prefix matching in both directions, so `ml_kem` is satisfied by
    `ml-kem-768` and `sha256` by `sha-256`. Generous on purpose: a strict
    equality rule reports spelling and parameter-set differences as misses,
    which buries the real ones under noise.
    """
    if found_ref in _ALIASES.get(truth_token, frozenset()):
        return True
    truth, found = _canonical(truth_token), _canonical(found_ref)
    if not truth or not found:
        return False
    return truth == found or found.startswith(truth) or truth.startswith(found)


def _ground_truth(data: bytes) -> set[str]:
    """Algorithms this object demonstrably contains, from its symbol table."""
    truth: set[str] = set()
    for symbol in read_symbols(data).names:
        if harvest._NOISE.match(symbol):
            continue
        for token in harvest.matched_algorithms(symbol):
            if token not in _NOT_AN_ALGORITHM:
                truth.add(token)
    return truth


def _detected(path: Path) -> set[str]:
    logger = logging.getLogger("evaluate")
    result = scanner.scan(path, logger=logger, temp_dir_factory=tempfile.TemporaryDirectory)
    found = set()
    for asset in result.assets:
        hypothesis = cast(dict[str, Any], asset.to_dict()["hypothesis"])
        name = hypothesis.get("name")
        if name:
            found.add(str(name))
    return found


def _collect(libraries: tuple[str, ...]) -> list[Case]:
    cases: list[Case] = []
    for unstripped in sorted(_CORPUS.rglob("*.a")):
        if unstripped.name.endswith(".stripped.a"):
            continue
        library = unstripped.parent.parent.name
        if libraries and library not in libraries:
            continue
        data = unstripped.read_bytes()
        truth = _ground_truth(data)
        if not truth:
            continue  # no symbol table, so no denominator -- excluded, not scored 0
        case = Case(library=library, config=unstripped.parent.name, truth=truth)
        case.found_unstripped = _detected(unstripped)
        stripped = unstripped.with_name(unstripped.name[: -len(".a")] + ".stripped.a")
        if stripped.is_file():
            case.has_stripped = True
            case.found_stripped = _detected(stripped)
        cases.append(case)
    return cases


def _recall(truth: set[str], found: set[str]) -> tuple[int, int, set[str]]:
    hit = {t for t in truth if any(_matches(t, f) for f in found)}
    return len(hit), len(truth), truth - hit


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", action="append", default=[])
    parser.add_argument("--markdown", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.ERROR)

    if not _CORPUS.is_dir():
        raise SystemExit(f"no corpus at {_CORPUS} — run `make corpus` first")

    cases = _collect(tuple(args.library))
    if not cases:
        raise SystemExit("no scorable artifacts (need unstripped archives with symbols)")

    per_library: dict[str, list[Case]] = collections.defaultdict(list)
    for case in cases:
        per_library[case.library].append(case)

    misses_unstripped: collections.Counter[str] = collections.Counter()
    misses_stripped: collections.Counter[str] = collections.Counter()
    totals = [0, 0, 0, 0]  # hit_u, total_u, hit_s, total_s

    rows = []
    for library in sorted(per_library):
        hit_u = total_u = hit_s = total_s = 0
        for case in per_library[library]:
            h, t, missed = _recall(case.truth, case.found_unstripped)
            hit_u += h
            total_u += t
            misses_unstripped.update(missed)
            if case.has_stripped:
                h2, t2, missed2 = _recall(case.truth, case.found_stripped)
                hit_s += h2
                total_s += t2
                misses_stripped.update(missed2)
        totals[0] += hit_u
        totals[1] += total_u
        totals[2] += hit_s
        totals[3] += total_s
        rows.append((library, len(per_library[library]), hit_u, total_u, hit_s, total_s))

    def pct(a: int, b: int) -> str:
        return f"{100 * a / b:.1f}%" if b else "-"

    if args.markdown:
        print("| Library | Builds | Recall (unstripped) | Recall (stripped) |")
        print("|---|--:|--:|--:|")
        for lib, n, hu, tu, hs, ts in rows:
            print(f"| {lib} | {n} | {pct(hu, tu)} ({hu}/{tu}) | {pct(hs, ts)} ({hs}/{ts}) |")
        print(
            f"| **ALL** | {len(cases)} | **{pct(totals[0], totals[1])}** "
            f"({totals[0]}/{totals[1]}) | **{pct(totals[2], totals[3])}** "
            f"({totals[2]}/{totals[3]}) |"
        )
    else:
        print(f"{'LIBRARY':<14}{'BUILDS':>7}{'UNSTRIPPED':>22}{'STRIPPED':>22}")
        print("-" * 65)
        for lib, n, hu, tu, hs, ts in rows:
            print(
                f"{lib:<14}{n:>7}{pct(hu, tu) + f' ({hu}/{tu})':>22}"
                f"{pct(hs, ts) + f' ({hs}/{ts})':>22}"
            )
        print("-" * 65)
        print(
            f"{'ALL':<14}{len(cases):>7}"
            f"{pct(totals[0], totals[1]) + f' ({totals[0]}/{totals[1]})':>22}"
            f"{pct(totals[2], totals[3]) + f' ({totals[2]}/{totals[3]})':>22}"
        )

    print()
    print("MISSES — algorithms proven present by symbols and not detected.")
    print("This list, not the percentage, is the work queue.")
    for label, misses in (("unstripped", misses_unstripped), ("stripped", misses_stripped)):
        if not misses:
            print(f"  {label}: none")
            continue
        print(f"  {label}:")
        for token, count in misses.most_common(15):
            print(f"      {token:<16} missed in {count} build(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
