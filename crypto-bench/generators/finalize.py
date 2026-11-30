#!/usr/bin/env python3
"""Assign the holdout split (20%, by input type, whole recipe groups) and write manifest.json.

The split is a pure function of (group, type) via sha1, so it is
reproducible. Holdout ground truth moves to ground_truth/holdout/.
"""
import hashlib
import os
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


# The holdout draw (DECISIONS D17): v1 was read while diagnosing on 2026-10-19, so it is no longer blind; v2 re-draws
# it after the 2026-11-17/18 gap-filling (GAPS.md step 14).
HOLDOUT_SEED = "holdout-v2"


def split(recs):
    fp = forced_public()
    by_type = defaultdict(lambda: defaultdict(list))
    for iid, (r, f) in recs.items():
        by_type[r["type"]][r["group"]].append(iid)
    holdout = set()
    for t, groups in by_type.items():
        total = sum(len(v) for v in groups.values())
        target = round(total * HOLDOUT_FRACTION)
        order = sorted((g for g in groups if g not in fp), key=lambda g: hashlib.sha1((HOLDOUT_SEED + "|" + t + "|" + g).encode()).hexdigest())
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
    # one source built as several input types (ELF + Mach-O + PE, script + its C extension) is one group across types:
    # those groups are drawn as a set of their own -- the same seeded hash, 20 % of them (at least one) to the holdout --
    # so a group never straddles the split and every type keeps holdout inputs
    members, types_of = defaultdict(list), defaultdict(set)
    for iid, (r, f) in recs.items():
        members[r["group"]].append(iid)
        types_of[r["group"]].add(r["type"])
    multi = sorted((g for g in members if len(types_of[g]) > 1 and g not in fp), key=lambda g: hashlib.sha1((HOLDOUT_SEED + "|multi|" + g).encode()).hexdigest())
    take = set(multi[:max(1, round(len(multi) * HOLDOUT_FRACTION))]) if multi else set()
    for g in multi:
        (holdout.update if g in take else holdout.difference_update)(members[g])
    return holdout


def prune_orphans(recs, force=False):
    """Delete ground truth with no manifest part and no input file (from an interrupted run)."""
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
    # derived answer-key fields (layers, hiding, primitive, importance, source_location): schema.json, DECISIONS D1
    import subprocess
    subprocess.run([sys.executable, str(ROOT / "tools" / "annotate_answer_key.py"), "--dir", str(GT)], check=True)
    if "BENCH_GT_DIR" not in os.environ:          # not during `runner.py verify` rebuilds
        subprocess.run([sys.executable, str(ROOT / "tools" / "answer_key_sources.py")], check=True)


if __name__ == "__main__":
    main()
