"""The detection scorecard — Phase 7 of `docs/plans/x1-knowledge-base-expansion.md`.

The plan states the rule this script exists to enforce: *"Growth in catalog
size is not growth in recall, and this plan cannot claim otherwise without
the corpus scorecard. A phase that grows the catalog without moving recall
is reported as such."* Phases 1-3 grew the catalog from 11 profiles to 39
and vendored 1,348 OIDs and 194 curves without ever measuring whether any
of it changed what the scanner finds. It could not, in fact, because none
of it was wired in — which is exactly the kind of thing a scorecard makes
impossible to miss.

**What this measures, and what it deliberately does not.** It measures what
each detection tier actually finds in every corpus artifact, and how fast.
It does *not* report recall against a list of what each library "should"
detect, because no such list exists as citable ground truth — a library's
documentation describes its API surface, not which constants survive
`-O2` into a stripped archive, and inventing the denominator would make
every recall number a statement about our own guesses. Precision has the
mirror problem: proving a hit is a false positive means proving the
algorithm is absent, which for a general-purpose crypto library is usually
false.

So the unit of measurement is a **baseline diff**. The scorecard is checked
in; a change that adds detections shows them by name, and a change that
loses one fails loudly. That is a weaker claim than a recall percentage and
a considerably more honest one — and unlike a percentage, it cannot be
improved by widening the catalog.

**Throughput is the weak number here, and deliberately secondary.** It is
wall-clock on whatever machine ran it, so it moves with CPU contention: two
runs of this script racing each other on the same host reported 5.0 MiB/s
where an idle run of the identical code reported 11.1. Treat a throughput
change as a prompt to measure again in isolation, never as a finding on its
own. The detection diff below is the part that is reproducible.

    python scripts/scorecard.py                    # compare against the baseline
    python scripts/scorecard.py --write-baseline   # record a new baseline
    python scripts/scorecard.py --markdown         # human-readable summary
    python scripts/scorecard.py --benchmark        # the frozen W0 benchmark (scripts/benchmark.py)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.native.api_markers import (  # noqa: E402
    find_api_markers,
)
from cbom_binary_scanner._internal.native.bignum_scanner import (  # noqa: E402
    scan_bignum_constants,
)
from cbom_binary_scanner._internal.native.constants import scan_constants  # noqa: E402
from cbom_binary_scanner._internal.native.oid_scanner import scan_oids  # noqa: E402
from cbom_binary_scanner._internal.x1.compiled import CURVE_SCAN_PROFILES  # noqa: E402
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES  # noqa: E402

CORPUS_ROOT = REPO_ROOT / "corpus" / "build"
BASELINE = REPO_ROOT / "docs" / "scorecard" / "baseline.json"

_SCAN_PROFILES = ALL_PROFILES + CURVE_SCAN_PROFILES


@dataclass(frozen=True)
class ArtifactScore:
    library: str
    config: str
    artifact: str
    size_bytes: int
    stripped: bool
    n2_symbols: tuple[str, ...]
    n3_constants: tuple[str, ...]
    n3b_bignums: tuple[str, ...]
    oids: tuple[str, ...]

    @property
    def key(self) -> str:
        return f"{self.library}/{self.config}/{self.artifact}"

    @property
    def all_refs(self) -> frozenset[str]:
        return frozenset(self.n2_symbols + self.n3_constants + self.n3b_bignums + self.oids)


def score_artifact(path: Path) -> tuple[ArtifactScore, float]:
    """Every tier's findings for one artifact, plus the wall-clock seconds
    the four scans took together."""
    data = path.read_bytes()
    library, config = path.parent.parent.name, path.parent.name

    started = time.perf_counter()
    markers = find_api_markers(data)
    constants = scan_constants(data)
    bignums = scan_bignum_constants(data, _SCAN_PROFILES)
    oids = scan_oids(data)
    elapsed = time.perf_counter() - started

    return (
        ArtifactScore(
            library=library,
            config=config,
            artifact=path.name,
            size_bytes=len(data),
            stripped=".stripped." in path.name,
            n2_symbols=tuple(sorted({m.registry_ref for m in markers if m.registry_ref})),
            n3_constants=tuple(sorted({h.registry_ref for h in constants})),
            n3b_bignums=tuple(sorted({h.registry_ref for h in bignums})),
            oids=tuple(sorted({h.registry_ref for h in oids})),
        ),
        elapsed,
    )


def collect(limit_libraries: tuple[str, ...] = ()) -> tuple[list[ArtifactScore], float, int]:
    if not CORPUS_ROOT.is_dir():
        raise SystemExit(f"no corpus at {CORPUS_ROOT} — run `make corpus` first")
    scores: list[ArtifactScore] = []
    total_seconds = 0.0
    total_bytes = 0
    for path in sorted(CORPUS_ROOT.rglob("*")):
        if not path.is_file() or path.suffix not in {".a", ".so", ".dll", ".dylib"}:
            continue
        library = path.parent.parent.name
        if limit_libraries and library not in limit_libraries:
            continue
        score, elapsed = score_artifact(path)
        scores.append(score)
        total_seconds += elapsed
        total_bytes += score.size_bytes
    return scores, total_seconds, total_bytes


@dataclass(frozen=True)
class Scorecard:
    """One measurement run, in the shape it is checked in.

    A dataclass rather than a bare dict for the reason the rest of the
    project gives: a typo in a key would silently compare nothing against
    nothing and report a clean diff.
    """

    artifacts: int
    libraries: tuple[str, ...]
    # Rounded hard: throughput is a regression tripwire, not a benchmark, and
    # an unrounded number would churn the checked-in file on every run.
    throughput_mib_per_s: float | None
    per_library: dict[str, dict[str, list[str]]]
    per_artifact: dict[str, list[str]]

    def to_json(self) -> dict[str, object]:
        return {
            "artifacts": self.artifacts,
            "libraries": list(self.libraries),
            "throughput_mib_per_s": self.throughput_mib_per_s,
            "per_library": self.per_library,
            "per_artifact": self.per_artifact,
        }

    @staticmethod
    def from_json(raw: dict[str, object]) -> Scorecard:
        per_library = raw["per_library"]
        per_artifact = raw["per_artifact"]
        throughput = raw["throughput_mib_per_s"]
        assert isinstance(per_library, dict)
        assert isinstance(per_artifact, dict)
        assert throughput is None or isinstance(throughput, (int, float))
        return Scorecard(
            artifacts=int(str(raw["artifacts"])),
            libraries=tuple(str(x) for x in list(raw["libraries"])),  # type: ignore[call-overload]
            throughput_mib_per_s=throughput,
            per_library=per_library,
            per_artifact=per_artifact,
        )


def as_document(scores: list[ArtifactScore], seconds: float, size: int) -> Scorecard:
    per_library: dict[str, dict[str, list[str]]] = {}
    for score in scores:
        entry = per_library.setdefault(score.library, {})
        for tier, refs in (
            ("n2_symbols", score.n2_symbols),
            ("n3_constants", score.n3_constants),
            ("n3b_bignums", score.n3b_bignums),
            ("oids", score.oids),
        ):
            entry[tier] = sorted(set(entry.get(tier, [])) | set(refs))
    return Scorecard(
        artifacts=len(scores),
        libraries=tuple(sorted(per_library)),
        throughput_mib_per_s=round(size / 1048576 / seconds, 1) if seconds else None,
        per_library=per_library,
        per_artifact={
            score.key: sorted(score.all_refs) for score in sorted(scores, key=lambda s: s.key)
        },
    )


def diff(current: Scorecard, baseline: Scorecard) -> int:
    """Prints the delta and returns a process exit code: non-zero if any
    artifact lost a detection it used to have."""
    gained_total: set[str] = set()
    lost_total: set[str] = set()
    changed = 0
    for key in sorted(set(current.per_artifact) | set(baseline.per_artifact)):
        cur = set(current.per_artifact.get(key, []))
        base = set(baseline.per_artifact.get(key, []))
        gained, lost = cur - base, base - cur
        if not gained and not lost:
            continue
        changed += 1
        print(f"\n{key}")
        if gained:
            print(f"  + {', '.join(sorted(gained))}")
        if lost:
            print(f"  - {', '.join(sorted(lost))}")
        gained_total |= gained
        lost_total |= lost

    print(
        f"\n{changed} artifact(s) changed; "
        f"{len(gained_total)} identities gained, {len(lost_total)} lost"
    )
    print(f"throughput: {baseline.throughput_mib_per_s} -> {current.throughput_mib_per_s} MiB/s")
    if lost_total:
        print(f"\nLOST: {', '.join(sorted(lost_total))}")
        return 1
    return 0


def markdown(document: Scorecard) -> str:
    lines = [
        "| Library | N2 symbols | N3 constants | N3b bignums | OIDs | Distinct |",
        "|---|--:|--:|--:|--:|--:|",
    ]
    for library in sorted(document.per_library):
        tiers = document.per_library[library]
        distinct = {ref for refs in tiers.values() for ref in refs}
        lines.append(
            f"| {library} | {len(tiers.get('n2_symbols', []))} "
            f"| {len(tiers.get('n3_constants', []))} "
            f"| {len(tiers.get('n3b_bignums', []))} "
            f"| {len(tiers.get('oids', []))} | **{len(distinct)}** |"
        )
    lines.append("")
    lines.append(
        f"{document.artifacts} artifacts, "
        f"{document.throughput_mib_per_s} MiB/s across all four tiers."
    )
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-baseline", action="store_true", help="record a new baseline")
    parser.add_argument("--markdown", action="store_true", help="print a summary table")
    parser.add_argument("--library", action="append", default=[], help="restrict to a library")
    parser.add_argument("--benchmark", action="store_true", help="score the frozen benchmark (W0)")
    parser.add_argument("--write-benchmark", action="store_true", help="freeze benchmark numbers")
    args = parser.parse_args(argv)

    if args.benchmark or args.write_benchmark:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from benchmark import run

        return run(write=args.write_benchmark)

    scores, seconds, size = collect(tuple(args.library))
    document = as_document(scores, seconds, size)

    if args.markdown:
        print(markdown(document))
        return 0

    if args.write_baseline:
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(
            json.dumps(document.to_json(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"wrote {BASELINE.relative_to(REPO_ROOT)}: {document.artifacts} artifacts")
        return 0

    if not BASELINE.is_file():
        raise SystemExit(f"no baseline at {BASELINE} — run with --write-baseline first")
    return diff(document, Scorecard.from_json(json.loads(BASELINE.read_text(encoding="utf-8"))))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
