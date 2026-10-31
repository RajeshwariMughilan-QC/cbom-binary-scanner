"""Lane ablation for one input: scan once, then re-run the scanner's own correlator
with evidence lanes removed, and emit one CycloneDX 1.7 document per configuration.

The scanner's code is not modified.  `pipeline.correlate` is wrapped only to capture its
inputs (evidence, coverage, library fingerprints, disabled directives); every configuration
then calls the real `correlate` and the real `emit_cbom`, so the "full" configuration is the
document the CLI would have printed.

usage: python scan_lanes.py <input_path> <out_root> <safe_id>
writes <out_root>/<config>/cbom-scan/<safe_id>.raw.json in the benchmark's RawResult shape.
"""
from __future__ import annotations

import dataclasses
import json
import sys
import tempfile
import time
from pathlib import Path

import cbom_binary_scanner._internal.pipeline as P
from cbom_binary_scanner._internal.cbom.emit import emit_cbom
from cbom_binary_scanner._internal.evidence import FamilyOnlyTier, MaterialTier, SpecificAlgorithmTier as S

LANES = ("names", "tables", "instr", "library", "managed", "artefact")
MANAGED_TIERS = {S.CALL_SITE, S.DECLARATION_USAGE, S.DECLARATION_TEXTUAL_REFERENCE, S.DECLARATION_ONLY,
                 S.REACHED_VIA_ABSTRACTION, FamilyOnlyTier.REFLECTION_UNVERIFIED}


def lane(rec) -> str:
    """Which evidence channel a record came from, by its producer and tier (never by its name)."""
    mod, tier = rec.producer_module, rec.producer_tier
    if mod == "M4":
        return "artefact"
    if mod == "M5" or tier == S.LIBRARY_DECLARED:
        return "library"
    if tier in MANAGED_TIERS:
        return "managed"
    if tier == S.N3C_INSTRUCTION_CONSTANTS:
        return "instr"
    if tier in (S.N3_CONSTANTS, S.N3B_BIGNUM):
        return "tables"
    if tier == S.N2_METADATA and mod == "M2":       # DER-encoded OIDs: constant bytes in data sections
        return "tables"
    if tier in (S.N2_METADATA, MaterialTier.M4_MATERIAL):   # symbols, imports, Go symbol/build metadata
        return "names"
    return "other"


def configs():
    yield "full", set(LANES) | {"other"}, True
    for ln in LANES:
        yield f"minus-{ln}", (set(LANES) | {"other"}) - {ln}, ln != "library"
    yield "no-constraint", set(LANES) | {"other"}, False
    for ln in ("names", "tables", "instr"):     # single-channel detectors; library fingerprints belong to the library lane
        yield f"only-{ln}", {ln}, False


def main() -> int:
    src, out_root, sid = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    captured = {}
    real = P.correlate

    def capture(ev, cov, fps=(), dis=()):
        captured.update(ev=ev, cov=cov, fps=fps)
        return real(ev, cov, fps, dis)

    P.correlate = capture
    import logging
    logging.basicConfig(level=logging.ERROR)
    t0 = time.perf_counter()
    err = None
    try:
        result = P.scan_artifact(src, logger=logging.getLogger("abl"), temp_dir_factory=tempfile.TemporaryDirectory)
    except Exception as e:                      # recorded per input as the benchmark does
        result, err = None, f"{type(e).__name__}: {e}"[:300]
    dur = time.perf_counter() - t0
    lane_counts = {}
    for name, keep, use_fps in configs():
        rec = {"input_path": str(src), "cmd": f"scan_lanes {name}", "exit_code": 0 if err is None else 1, "stdout": "",
               "stderr": "", "duration_s": round(dur, 3), "peak_rss_kb": None, "error": err, "timeout": False,
               "skipped": None, "extra": {}}
        if err is None:
            ev = tuple(e for e in captured["ev"] if lane(e) in keep)
            dis = P._collect_disabled_algorithm_directives(ev)
            assets = real(ev, captured["cov"], captured["fps"] if use_fps else (), dis)
            res = dataclasses.replace(result, evidence=ev, assets=assets)
            doc = emit_cbom(res, serial_number="00000000-0000-0000-0000-000000000000",
                            timestamp="2023-11-14T22:13:20Z").cyclonedx_1_7
            rec["stdout"] = json.dumps(doc, indent=1, sort_keys=True)
        d = out_root / name / "cbom-scan"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{sid}.raw.json").write_text(json.dumps(rec), encoding="utf-8")
    if err is None:
        for e in captured["ev"]:
            lane_counts[lane(e)] = lane_counts.get(lane(e), 0) + 1
    print(json.dumps({"id": sid, "dur": round(dur, 3), "err": err, "lanes": lane_counts}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
