#!/usr/bin/env python3
"""Assigns the blind split (20% holdout, stratified by input type, drawn on whole recipe groups) and writes manifest.json.

The split is a pure function of (group name, type): sha1 ordering, so it is reproducible and independent of any tool.
Ground truth of holdout inputs moves to ground_truth/holdout/ (kept out of tool-tuning workflows by convention, spec rule 7).
"""
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GT = ROOT / "ground_truth"
HOLDOUT_FRACTION = 0.20


def load_all():
    recs = {}
    for sp in ("public", "holdout"):
        d = GT / sp
        d.mkdir(parents=True, exist_ok=True)
        for f in sorted(d.glob("*.json")):
            r = json.loads(f.read_text(encoding="utf-8"))
            if r["input_id"] in recs and f.stat().st_mtime < recs[r["input_id"]][1].stat().st_mtime:
                f.unlink()
                continue
            if r["input_id"] in recs:
                recs[r["input_id"]][1].unlink()
            recs[r["input_id"]] = (r, f)
    return recs


def forced_public():
    f = GT / "archive_component_groups.json"
    return set(json.loads(f.read_text(encoding="utf-8"))) if f.exists() else set()


def split(recs):
    fp = forced_public()
    by_type = defaultdict(lambda: defaultdict(list))
    for iid, (r, f) in recs.items():
        by_type[r["type"]][r["group"]].append(iid)
    holdout = set()
    for t, groups in by_type.items():
        total = sum(len(v) for v in groups.values())
        target = round(total * HOLDOUT_FRACTION)
        order = sorted((g for g in groups if g not in fp), key=lambda g: hashlib.sha1(("holdout-v1|" + t + "|" + g).encode()).hexdigest())
        got = 0
        for g in order:
            if got >= target:
                break
            # take a whole group unless that overshoots by more than half the group
            n = len(groups[g])
            if got + n > target and (got + n - target) > n / 2 and got > 0:
                continue
            holdout.update(groups[g])
            got += n
    return holdout


def prune_orphans(recs, force=False):
    """ground truth without a manifest part AND without an input file is a leftover of an interrupted generator run: delete it"""
    parts = set()
    for p in (ROOT / "manifest_parts").glob("*.json"):
        parts |= {x["id"] for x in json.loads(p.read_text(encoding="utf-8"))}
    gone = 0
    for iid, (r, f) in list(recs.items()):
        if iid not in parts and (force or not (ROOT / "inputs" / iid).exists()):
            f.unlink()
            if force:
                (ROOT / "inputs" / iid).unlink(missing_ok=True)
            del recs[iid]
            gone += 1
    if gone:
        print(f"pruned {gone} stale ground-truth files (no manifest part, no input file)")


def main():
    recs = load_all()
    prune_orphans(recs, force="--prune" in sys.argv)
    hold = split(recs)
    for iid, (r, f) in recs.items():
        want = "holdout" if iid in hold else "public"
        r["split"] = want
        dst = GT / want / f.name
        dst.write_text(json.dumps(r, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        if f.parent.name != want:
            f.unlink()
    # manifest
    parts = []
    for p in sorted((ROOT / "manifest_parts").glob("*.json")):
        parts += json.loads(p.read_text(encoding="utf-8"))
    by_id = {p["id"]: p for p in parts}
    sources = {}
    lock = ROOT / "generators" / "native" / "sources.lock.json"
    if lock.exists():
        sources = json.loads(lock.read_text(encoding="utf-8"))
    inputs = []
    for iid, (r, f) in sorted(recs.items()):
        p = by_id.get(iid)
        if not p:
            print("WARNING: no manifest part for", iid, file=sys.stderr)
            continue
        p = dict(p)
        p["split"] = r["split"]
        p["sha256"] = r["sha256"]
        inputs.append(p)
    n = len(inputs)
    neg = sum(1 for iid, (r, f) in recs.items() if r["negative"])
    man = {"schema": 1, "generated_by": "generators/finalize.py", "counts": {"inputs": n, "holdout": sum(1 for p in inputs if p["split"] == "holdout"),
           "negative": neg}, "sources": sources, "inputs": inputs}
    (ROOT / "manifest.json").write_text(json.dumps(man, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"manifest: {n} inputs, holdout {man['counts']['holdout']} ({100 * man['counts']['holdout'] / max(n, 1):.1f}%), negatives {neg} ({100 * neg / max(n, 1):.1f}%)")


if __name__ == "__main__":
    main()
