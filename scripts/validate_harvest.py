"""Leave-one-library-out validation of the W1 symbol harvest (P5 of W1 in
`docs/plans/coverage-leadership-roadmap.md`).

A harvested table could score well on the reference simply because each
library's own symbols are in it. This holds one library out at a time —
its symbols and, for OpenSSL, its upstream manifest — rebuilds the
attribution table from the other libraries plus the rules, and re-measures
that library's reference recall. The held-out number is what the approach
achieves on a library it has never seen; the gap to the full number is how
much of the full score is memorisation.

    python scripts/validate_harvest.py
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.native import api_markers  # noqa: E402
from cbom_binary_scanner._internal.native.api_markers import MarkerIndex  # noqa: E402
from cbom_binary_scanner._internal.x1 import compiled  # noqa: E402
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES  # noqa: E402


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_v", REPO_ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _attribution(rows: list[tuple[str, str, str, str]]) -> dict[str, str]:
    """compile_x1.build_symbol_index's merge, over a given harvest."""
    owners: dict[str, set[str]] = {}
    for profile in ALL_PROFILES:
        for symbol in profile.symbols:
            owners.setdefault(symbol, set()).add(profile.registry_ref)
    table = {s: next(iter(r)) for s, r in owners.items() if len(r) == 1}
    for marker, ref, _libraries, _label in rows:
        if marker not in owners:
            table[marker] = ref
    return table


def _install(table: dict[str, str]) -> None:
    # Both consumers of the table: the exact matcher, and scan-time rule
    # attribution, which skips names the table already covers — left alone,
    # it would still think the held-out library's names are covered.
    compiled.SYMBOL_ATTRIBUTION = table
    api_markers._PROFILE_SYMBOLS = table
    generic = [m for markers in api_markers._GENERIC_MARKERS.values() for m in markers]
    api_markers._INDEX = MarkerIndex([*table, *generic])


def main() -> int:
    harvest = _load("harvest_symbols")
    recall = _load("reference_recall")
    reference = json.loads(recall.REFERENCE.read_text(encoding="utf-8"))["artifacts"]
    by_library: dict[str, list[str]] = {}
    for rel_path in reference:
        library = rel_path.split("/")[0]
        if library != "go" and not recall._is_stripped(rel_path):
            by_library.setdefault(library, []).append(rel_path)

    full_rows = harvest.harvest_table()
    totals = {"full": [0, 0], "held_out": [0, 0]}
    print(f"{'library':12} {'full':>12} {'held out':>12}")
    for library, paths in sorted(by_library.items()):
        scores = {}
        for mode, rows in (("full", full_rows), ("held_out", harvest.harvest_table(library))):
            _install(_attribution(rows))
            hit = total = 0
            for rel_path in paths:
                expected = {
                    recall._canonical(f["algorithm"])
                    for f in reference[rel_path]["findings"]
                    if f["confidence"] == "certain"
                }
                found = recall._scan_names(recall.CORPUS_ROOT / rel_path)
                hit += len(expected & found)
                total += len(expected)
            scores[mode] = (hit, total)
            totals[mode][0] += hit
            totals[mode][1] += total
        (fh, ft), (hh, ht) = scores["full"], scores["held_out"]
        full = f"{fh:4}/{ft:<4} {100 * fh / ft:5.1f}%"
        held = f"{hh:4}/{ht:<4} {100 * hh / ht:5.1f}%"
        print(f"{library:12} {full}  {held}")
    for mode, (hit, total) in totals.items():
        print(f"{mode:>10}: {hit}/{total} = {100 * hit / total:.1f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
