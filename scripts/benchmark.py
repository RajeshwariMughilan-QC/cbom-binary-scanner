"""The frozen benchmark — W0 of `docs/plans/coverage-leadership-roadmap.md`.

Scores every input in `corpus/benchmark/inputs.json` (rebuilt by
`corpus/benchmark/rebuild_inputs.py`) with the public `scan()` and reports,
per input:

- **recall** against the reviewed ground truth: `native_reference.json` (a
  blind manual inventory, 2026-09-30) for native inputs and
  `fixture_reference.json` (written from each fixture's own source, not
  blind) for managed and configuration inputs. Only `certain` entries count.
  A truth entry with a key size or curve counts only when a finding carries
  that parameter too, so `RSA-1024` and `RSA-4096` are scored separately;
- **junk names**: algorithm names the scan emitted that no vendored
  vocabulary (CycloneDX names and families, OpenSSL `objects.txt` short and
  long names, BouncyCastle, liboqs), no curve registry, no scan profile and
  not the input's own ground truth recognise, even after a key size and a
  mode are stripped — a string the scanner promoted to an algorithm by mistake;
- **false attributions**: a resolved library fingerprint naming a library
  other than the one the input is, or a version other than the pinned one;
- **unclassified**: emitted algorithm names with no quantum-risk verdict
  (the W2 gate counts these);
- **table-only**: names the scan recorded as compiled-in OID-table entries
  rather than findings (W7);
- **unrecognized**: `unrecognizedFormat` coverage on an input the scanner
  did parse (W7);
- **runtime**: wall-clock seconds of the scan (a tripwire, not a benchmark).

    python scripts/scorecard.py --benchmark                 # compare to the frozen numbers
    python scripts/scorecard.py --benchmark --write-benchmark
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.pqc_classifier import classify
from cbom_binary_scanner._internal.x1.compiled import CURVE_SCAN_PROFILES
from cbom_binary_scanner._internal.x1.curves_generated import CURVES_BY_NAME
from cbom_binary_scanner._internal.x1.identity_generated import ALGORITHM_FAMILY_DEFS, ALL_OIDS
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.vocabulary_generated import VOCABULARY

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH = REPO_ROOT / "corpus" / "benchmark"
INPUTS = BENCH / "inputs.json"
FROZEN = REPO_ROOT / "docs" / "scorecard" / "benchmark.json"
_TRUTH_FILES = ("native_reference.json", "fixture_reference.json")

# Documented spelling equivalences only (see reference_recall.py for the
# rationale): SEC 2 / RFC 4492 Appendix A curve synonyms, JCA vs. registry
# spellings of one algorithm, and protocol version spellings.
_ALIASES = {
    "desede": "3des",
    "tripledes": "3des",
    "tdes": "3des",
    "desedecbc": "3descbc",
    "prime256v1": "secp256r1",
    "nistp256": "secp256r1",
    "p256": "secp256r1",
    "nistp384": "secp384r1",
    "p384": "secp384r1",
    "nistp521": "secp521r1",
    "p521": "secp521r1",
    "tlsv10": "tlsv1",
    "tls10": "tlsv1",
    "tls11": "tlsv11",
    "tls12": "tlsv12",
    "tls13": "tlsv13",
    "ecdsawithsha256": "sha256withecdsa",
    "sha256withrsaencryption": "sha256withrsa",
    "sha1withrsaencryption": "sha1withrsa",
    "rsasha256": "sha256withrsa",
    "hmacsha1": "hmacsha1",
}


def canonical(name: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    return _ALIASES.get(key, key)


def _reference_canonical(name: str) -> str:
    # The native reference is scored exactly as reference_recall.py scores it.
    from reference_recall import _canonical

    return _canonical(name)


@dataclass
class InputScore:
    path: str
    kind: str
    expected: int
    hit: int
    missed: list[str]
    junk: list[str]
    false_attributions: list[str]
    unclassified: list[str]
    table_only: int
    unrecognized: int
    seconds: float

    def to_json(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "expected": self.expected,
            "hit": self.hit,
            "missed": self.missed,
            "junk": self.junk,
            "false_attributions": self.false_attributions,
            "unclassified": self.unclassified,
            "table_only": self.table_only,
            "unrecognized": self.unrecognized,
        }


def _known_names() -> set[str]:
    known: set[str] = set()
    for token, ref, _resolution, _sources in VOCABULARY:
        known.add(canonical(token))
        known.add(canonical(ref))
    for entry in ALL_OIDS:
        for name in (entry.short_name, entry.long_name):
            if name:
                known.add(canonical(name))
                known.add(canonical(name.removeprefix("id-")))
    known.update(canonical(family.family) for family in ALGORITHM_FAMILY_DEFS)
    known.update(canonical(name) for name in CURVES_BY_NAME)
    known.update(canonical(p.registry_ref) for p in ALL_PROFILES + CURVE_SCAN_PROFILES)
    return known


_MODE_SUFFIX = re.compile(
    r"^(.*?)(\d{3})?(cbc|ecb|cfb|ofb|ctr|gcm|ccm|xts|ocb|siv|kw|ede|edecbc)?$"
)


def _is_known(name: str, known: set[str]) -> bool:
    """A name is known when it, or its base after a key size and a mode are
    stripped (`aes-128-gcm` -> `aes`), is in a vendored vocabulary."""
    key = canonical(name)
    if key in known:
        return True
    match = _MODE_SUFFIX.match(key)
    return bool(match and match.group(1) in known and (match.group(2) or match.group(3)))


def _truth() -> dict[str, list[dict[str, object]]]:
    merged: dict[str, list[dict[str, object]]] = {}
    for name in _TRUTH_FILES:
        raw = json.loads((BENCH / name).read_text(encoding="utf-8"))["artifacts"]
        for rel, entry in raw.items():
            key = rel if rel.startswith("tests/") else f"corpus/build/{rel}"
            merged[key] = entry["findings"]
    return merged


def _truth_key(entry: dict[str, object], native: bool) -> str:
    base = (_reference_canonical if native else canonical)(str(entry["algorithm"]))
    if entry.get("key_size"):
        base += f"#{entry['key_size']}"
    if entry.get("curve"):
        base += f"@{canonical(str(entry['curve']))}"
    return base


def _found_keys(evidence: list[dict[str, object]], native: bool) -> set[str]:
    norm = _reference_canonical if native else canonical
    found: set[str] = set()
    for record in evidence:
        if record.get("finding_type") == "compiledInTable":
            continue  # a compiled-in table entry is not a finding
        hypothesis = record["hypothesis"]
        assert isinstance(hypothesis, dict)
        params = record.get("parameters") or {}
        assert isinstance(params, dict)
        names = {str(hypothesis.get("name") or hypothesis.get("subject_name") or "")}
        for field in ("cipher_suites", "enabled_features", "algorithms"):
            names.update(str(v) for v in hypothesis.get(field) or ())
        for field in ("version", "protocol_type", "material_type", "signature_algorithm"):
            if hypothesis.get(field):
                names.add(str(hypothesis[field]))
        for field in ("hash_algorithm", "mode"):
            if params.get(field):
                names.add(str(params[field]))
        if params.get("curve"):
            names.add(str(params["curve"]))
        key_size = params.get("key_size") or hypothesis.get("key_size_bits")
        curve = params.get("curve") or hypothesis.get("key_curve")
        if hypothesis.get("key_algorithm"):
            names.add(str(hypothesis["key_algorithm"]))
        if hypothesis.get("protocol_type") and hypothesis.get("version"):
            names.add(f"{hypothesis['protocol_type']}v{hypothesis['version']}")
        if params.get("mode") and hypothesis.get("name"):
            names.add(f"{hypothesis['name']}-{params['mode']}")
        for raw in names - {""}:
            key = norm(raw)
            found.add(key)
            if "-" in raw and native:
                tail = raw.rsplit("-", 1)[1].lower()
                if tail in {
                    "cbc",
                    "ecb",
                    "cfb",
                    "ofb",
                    "ctr",
                    "gcm",
                    "ccm",
                    "xts",
                    "ocb",
                    "siv",
                    "kw",
                }:
                    found.add(tail)
            if key_size:
                found.add(f"{key}#{key_size}")
            if curve:
                found.add(f"{key}@{canonical(str(curve))}")
    return found


def _library_matches(detail: str, library: str, version: str | None) -> bool:
    expected = re.sub(r"[^a-z0-9+]", "", library.lower())
    got = re.sub(r"[^a-z0-9+ .]", "", detail.lower())
    name = got.split(" ", 1)[0].replace(".", "")
    synonyms = {"mbedtls": {"mbedtls", "mbed"}, "awslc": {"awslc"}, "go": {"go", "golang"}}
    if name not in synonyms.get(expected, {expected}):
        return False
    if version and " " in got:
        found_version = got.split(" ", 1)[1].strip()
        if not found_version[:1].isdigit():
            return True  # "(unknown version)": nothing claimed, nothing wrong
        return version.startswith(found_version) or found_version.startswith(version)
    return True


def score_input(
    entry: dict[str, object], truth: list[dict[str, object]], known: set[str]
) -> InputScore:
    path = REPO_ROOT / str(entry["path"])
    native = entry["kind"] == "native"
    started = time.perf_counter()
    result = cbom_binary_scanner.scan(
        path, logger=logging.getLogger("benchmark"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    seconds = time.perf_counter() - started
    document = result.to_dict()
    evidence = document["evidence"]
    coverage = document["coverage"]
    assert isinstance(evidence, list) and isinstance(coverage, list)

    expected = {_truth_key(t, native) for t in truth if t["confidence"] == "certain"}
    found = _found_keys(evidence, native)
    hit = expected & found

    truth_names = {canonical(str(t["algorithm"])) for t in truth}
    junk: set[str] = set()
    unclassified: set[str] = set()
    table_only = 0
    for record in evidence:
        hypothesis = record["hypothesis"]
        if hypothesis.get("kind") != "algorithm":
            continue
        name = hypothesis_name_of(hypothesis)
        if record.get("finding_type") == "compiledInTable":
            table_only += 1
            continue
        verdict = classify(name).source
        # A name the classifier itself calls "not an algorithm" is no evidence of one.
        no_algorithm = verdict is None or verdict.startswith("not an algorithm")
        if no_algorithm and not _is_known(name, known) and canonical(name) not in truth_names:
            junk.add(name)
        if verdict is None:
            unclassified.add(name)

    false_attributions = []
    if native and entry.get("library"):
        for flag in coverage:
            if flag["flag"] != "libraryFingerprintResolved":
                continue
            for detail in str(flag["detail"]).split(", "):
                version = entry.get("version")
                if not _library_matches(detail, str(entry["library"]), version):  # type: ignore[arg-type]
                    false_attributions.append(detail)
    unrecognized = sum(1 for flag in coverage if flag["flag"] == "unrecognizedFormat")
    return InputScore(
        path=str(entry["path"]),
        kind=str(entry["kind"]),
        expected=len(expected),
        hit=len(hit),
        missed=sorted(expected - found),
        junk=sorted(junk),
        false_attributions=sorted(false_attributions),
        unclassified=sorted(unclassified),
        table_only=table_only,
        unrecognized=unrecognized,
        seconds=seconds,
    )


def hypothesis_name_of(hypothesis: dict[str, object]) -> str:
    return str(hypothesis.get("name") or "")


def _quiet_third_party_logging() -> None:
    try:
        from loguru import logger

        logger.remove()
    except ImportError:
        pass


def run(write: bool) -> int:
    _quiet_third_party_logging()
    inputs = json.loads(INPUTS.read_text(encoding="utf-8"))["inputs"]
    truth = _truth()
    known = _known_names()
    scores: list[InputScore] = []
    for entry in inputs:
        path = REPO_ROOT / entry["path"]
        if not path.is_file():
            print(f"  not built: {entry['path']}")
            continue
        score = score_input(entry, truth.get(entry["path"], []), known)
        scores.append(score)
        recall = f"{score.hit:3}/{score.expected:<3}" if score.expected else "   -   "
        print(
            f"{score.path[-58:]:58} {recall} junk={len(score.junk)} "
            f"false={len(score.false_attributions)} uncl={len(score.unclassified)} "
            f"table={score.table_only} unrec={score.unrecognized} {score.seconds:6.1f}s"
        )
    totals = _totals(scores)
    for line in _total_lines(totals):
        print(line)
    if write:
        FROZEN.write_text(
            json.dumps(
                {"totals": totals, "inputs": {s.path: s.to_json() for s in scores}},
                indent=1,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"wrote {FROZEN.relative_to(REPO_ROOT)}")
        return 0
    if FROZEN.is_file():
        frozen = json.loads(FROZEN.read_text(encoding="utf-8"))["totals"]
        print("frozen:", json.dumps(frozen, sort_keys=True))
    return 0


def _totals(scores: list[InputScore]) -> dict[str, object]:
    def group(kind: str, stripped: bool | None = None) -> list[InputScore]:
        chosen = [s for s in scores if s.kind == kind]
        if stripped is not None:
            chosen = [s for s in chosen if (".stripped." in s.path) == stripped]
        return chosen

    out: dict[str, object] = {}
    for label, chosen in (
        ("native_unstripped", group("native", stripped=False)),
        ("native_stripped", group("native", stripped=True)),
        ("managed", group("managed")),
        ("config", group("config")),
    ):
        out[label] = {
            "hit": sum(s.hit for s in chosen),
            "expected": sum(s.expected for s in chosen),
            "junk": sum(len(s.junk) for s in chosen),
            "false_attributions": sum(len(s.false_attributions) for s in chosen),
            "unclassified": sum(len(s.unclassified) for s in chosen),
            "table_only": sum(s.table_only for s in chosen),
            "unrecognized": sum(s.unrecognized for s in chosen),
        }
    out["inputs"] = len(scores)
    out["unclassified_distinct"] = len({n for s in scores for n in s.unclassified})
    out["seconds"] = round(sum(s.seconds for s in scores))
    return out


def _total_lines(totals: dict[str, object]) -> list[str]:
    lines = []
    for label in ("native_unstripped", "native_stripped", "managed", "config"):
        row = totals[label]
        assert isinstance(row, dict)
        pct = 100 * row["hit"] / row["expected"] if row["expected"] else 0.0
        lines.append(
            f"{label:>18}: recall {row['hit']}/{row['expected']} = {pct:.1f}%  junk {row['junk']}  "
            f"false attributions {row['false_attributions']}  unclassified {row['unclassified']}  "
            f"table-only {row['table_only']}  unrecognized {row['unrecognized']}"
        )
    lines.append(
        f"{'all':>18}: {totals['inputs']} inputs, {totals['unclassified_distinct']} distinct "
        f"unclassified names, {totals['seconds']} s"
    )
    return lines
