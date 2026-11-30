#!/usr/bin/env python3
"""Benchmark orchestrator: build | verify | run | score | report | status | all (see Makefile).

- run: execute adapters; store raw output and timing/memory under results/<run_id>/<tool>/.
- score: re-normalise stored output and match it to ground truth (never re-runs tools).
- report: write report/summary.md and report/index.html.
"""
import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from scorer.vocabulary import Vocabulary  # noqa: E402
from scorer.scoring import load_ground_truth, in_scope, safe, score_run, tool_output_to_json  # noqa: E402
from scorer.report import render_markdown, render_html  # noqa: E402


def latest_run() -> Path:
    p = ROOT / "results" / "LATEST"
    if not p.exists():
        sys.exit("no run yet: make run")
    return ROOT / "results" / p.read_text().strip()


# ------------------------------------------------------------------------------------------------- build
def cmd_build(args):
    cmd = [sys.executable, str(ROOT / "generators" / "build_all.py")] + (["--steps", args.steps] if args.steps else []) + (["--with-libs"] if args.with_libs else [])
    subprocess.run(cmd, check=True)
    subprocess.run([sys.executable, str(ROOT / "generators" / "finalize.py")] + ([] if args.steps else ["--prune"]), check=True)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def cmd_verify(args):
    man = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    bad, missing, ok = [], [], 0
    for it in man["inputs"]:
        p = ROOT / "inputs" / it["path"]
        if not p.exists():
            missing.append(it["id"])
        elif sha256_file(p) != it["sha256"]:
            bad.append(it["id"])
        else:
            ok += 1
    print(f"integrity: {ok} inputs match manifest, {len(bad)} hash mismatches, {len(missing)} missing")
    if bad or missing:
        for i in (bad + missing)[:30]:
            print("  -", i)
        sys.exit(1)
    if args.integrity_only:
        return
    tmp = Path(args.workdir or (ROOT / "build" / "verify"))
    if tmp.exists():
        shutil.rmtree(tmp)
    (tmp / "inputs").mkdir(parents=True)
    env = dict(os.environ, BENCH_INPUTS=str(tmp / "inputs"), BENCH_GT_DIR=str(tmp / "gt"), BENCH_PARTS_DIR=str(tmp / "parts"), BENCH_VERIFY="1")
    cmd = [sys.executable, str(ROOT / "generators" / "build_all.py")] + (["--steps", args.steps] if args.steps else []) + (["--with-libs"] if args.with_libs else [])
    r = subprocess.run(cmd, env=env)
    if r.returncode:
        sys.exit("rebuild failed")
    same, differ, absent, nonrepro_ok = 0, [], [], []
    for it in man["inputs"]:
        q = tmp / "inputs" / it["path"]
        if args.steps and not q.exists():
            continue
        if not q.exists():
            absent.append(it["id"])
            continue
        if sha256_file(q) == it["sha256"]:
            same += 1
        else:
            differ.append({"id": it["id"], "declared_reproducible": it.get("reproducible", True), "note": it.get("repro_note", "")})
    unexpected = [d for d in differ if d["declared_reproducible"]]
    report = {"identical": same, "different": len(differ), "not_rebuilt": len(absent), "unexpected_differences": unexpected, "declared_non_reproducible_differences": [d for d in differ if not d["declared_reproducible"]]}
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "verify_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"rebuild: {same} identical, {len(differ)} different ({len(unexpected)} unexpected), {len(absent)} not rebuilt in this pass")
    for d in unexpected[:30]:
        print("  UNEXPECTED non-reproducible:", d["id"])
    if unexpected:
        sys.exit(1)


# ------------------------------------------------------------------------------------------------- run
def select_adapters(names: str):
    from adapters import all_adapters, by_name
    ads = all_adapters() if names == "all" else by_name(names.split(","))
    return ads


def cmd_run(args):
    ads = select_adapters(args.tools)
    meta_tools = []
    usable = []
    for a in ads:
        ok, why = a.available()
        info = a.info()
        meta_tools.append(info)
        print(f"  {a.name:16s} {'available' if ok else 'UNAVAILABLE: ' + why}")
        if ok:
            usable.append(a)
    splits = ["public", "holdout"] if args.split == "all" else [args.split]
    gts = load_ground_truth(ROOT, splits)
    run_id = args.run_id or time.strftime("run_%Y%m%d_%H%M%S")
    rd = ROOT / "results" / run_id
    rd.mkdir(parents=True, exist_ok=True)
    stride = {}
    for s in (args.stride or "").split(","):
        if "=" in s:
            k, v = s.split("=")
            stride[k.strip()] = int(v)
    tasks = []
    for a in usable:
        (rd / a.name).mkdir(exist_ok=True)
        ids = sorted(i for i, g in gts.items() if in_scope(a, g))
        k = stride.get(a.name, 1)
        if k > 1:
            ids = [i for n, i in enumerate(sorted(ids, key=lambda x: hashlib.sha1(x.encode()).hexdigest())) if n % k == 0]
        if args.limit:
            ids = ids[:args.limit]
        for i in ids:
            if (rd / a.name / (safe(i) + ".raw.json")).exists() and not args.force:
                continue
            tasks.append((a, gts[i]))
    print(f"run {run_id}: {len(tasks)} tool executions ({len(usable)} tools, splits={splits}, jobs={args.jobs}, twice={args.twice})")
    done = 0
    t0 = time.time()

    def work(t):
        a, g = t
        wd = ROOT / "build" / "work" / a.name / safe(g.input_id)
        raw = a.run(ROOT / "inputs" / g.input_id, wd, args.timeout)
        d = raw.to_json()
        if args.twice and int(hashlib.sha1(g.input_id.encode()).hexdigest()[:6], 16) % max(args.twice_stride, 1) == 0:
            raw2 = a.run(ROOT / "inputs" / g.input_id, wd, args.timeout)
            from scorer.vocabulary import Vocabulary
            v = Vocabulary()
            n1 = json.dumps(tool_output_to_json(a.normalise(raw, v)), sort_keys=True) if raw.ok else raw.error or "x"
            n2 = json.dumps(tool_output_to_json(a.normalise(raw2, v)), sort_keys=True) if raw2.ok else raw2.error or "x"
            d["extra"]["nondeterministic"] = n1 != n2
            d["extra"]["stdout_differs"] = raw.stdout != raw2.stdout
            d["extra"]["second_run_duration_s"] = raw2.duration_s
        shutil.rmtree(wd, ignore_errors=True)
        (rd / a.name / (safe(g.input_id) + ".raw.json")).write_text(json.dumps(d), encoding="utf-8")
        return a.name, g.input_id, raw

    with cf.ThreadPoolExecutor(args.jobs) as ex:
        for name, iid, raw in ex.map(work, tasks):
            done += 1
            if done % 25 == 0 or done == len(tasks):
                print(f"  [{done}/{len(tasks)}] {time.time() - t0:.0f}s last: {name} {iid[-60:]} {'ok' if raw.ok else (raw.skipped or raw.error or 'timeout')[:60]}", flush=True)
    meta = {"run_id": run_id, "tools": meta_tools, "splits": splits, "jobs": args.jobs, "twice": args.twice, "stride": stride, "timeout_s": args.timeout,
            "started": time.strftime("%Y-%m-%dT%H:%M:%S"), "host": "Windows 11 + WSL2 Ubuntu 24.04"}
    old = rd / "meta.json"
    if old.exists():
        # adding tools to an existing run: keep its metadata (label, start, wall, build, ...) and record the amendment
        prev = json.loads(old.read_text())
        known = {t["name"] for t in meta["tools"]}
        tools = meta["tools"] + [t for t in prev.get("tools", []) if t["name"] not in known]
        amend = {"at": meta["started"], "tools": sorted(known), "command": " ".join(sys.argv)}
        meta = {**prev, "tools": tools, "amendments": prev.get("amendments", []) + [amend]}
    old.write_text(json.dumps(meta, indent=1))
    (ROOT / "results" / "LATEST").write_text(run_id)


# ------------------------------------------------------------------------------------------------- score / report
def cmd_score(args):
    rd = Path(args.run) if args.run else latest_run()
    meta = json.loads((rd / "meta.json").read_text())
    vocab = Vocabulary()
    from adapters import all_adapters
    ads = [a for a in all_adapters() if any(t["name"] == a.name and t["available"] for t in meta["tools"])]
    for a in ads:                               # versions as recorded at run time
        a._version = next(t["version"] for t in meta["tools"] if t["name"] == a.name)
    scores = score_run(ROOT, rd, ads, vocab, splits=meta["splits"], non_security=args.non_security)
    (rd / "scores.json").write_text(json.dumps(scores, indent=1), encoding="utf-8")
    print(f"scored {rd.name}: tools={list(scores['tools'])}")
    return scores


def gt_stats(splits):
    gts = load_ground_truth(ROOT, ["public", "holdout"])
    n = len(gts)
    from collections import Counter
    types = Counter(g.type for g in gts.values())
    algs = set()
    for g in gts.values():
        for f in g.findings:
            algs.add(f.algorithm)
    neg = sum(g.negative for g in gts.values())
    hold = sum(g.split == "holdout" for g in gts.values())
    return {"inputs": n, "public": n - hold, "holdout": f"{hold} ({100 * hold / max(n, 1):.1f}%)", "negative/decoy inputs": f"{neg} ({100 * neg / max(n, 1):.1f}%)",
            "distinct ground-truth algorithms": len(algs), "ground-truth findings": sum(len(g.findings) for g in gts.values()),
            "by type": ", ".join(f"{k}={v}" for k, v in sorted(types.items()))}


def cmd_report(args):
    rd = Path(args.run) if args.run else latest_run()
    scores_p = rd / "scores.json"
    if not scores_p.exists() or args.rescore:
        cmd_score(argparse.Namespace(run=str(rd), non_security="include"))
    scores = json.loads(scores_p.read_text())
    meta = json.loads((rd / "meta.json").read_text())
    md = render_markdown(scores, meta, gt_stats(meta["splits"]))
    out = ROOT / "report"
    out.mkdir(exist_ok=True)
    (out / "summary.md").write_text(md, encoding="utf-8")
    drill = collect_drilldown(rd, scores, meta)
    (out / "index.html").write_text(render_html(md, drill), encoding="utf-8")
    print(f"report written: {out / 'summary.md'}, {out / 'index.html'}")


def collect_drilldown(rd: Path, scores, meta, cap=300):
    from scorer.matcher import Matcher
    from scorer.scoring import outcome_for
    from adapters import all_adapters
    vocab = Vocabulary()
    matcher = Matcher(vocab)
    gts = load_ground_truth(ROOT, meta["splits"])
    out = []
    for a in all_adapters():
        if a.name not in scores["tools"]:
            continue
        n = 0
        for gt in gts.values():
            if not in_scope(a, gt):
                continue
            oc = outcome_for(a, gt, rd, matcher, vocab)
            if not oc or not oc.match:
                continue
            m = oc.match
            if m.fp_params or m.fn_params or m.decoy_hits:
                out.append({"tool": a.name, "input": gt.input_id, "fp": m.fp_params, "fn": m.fn_params, "decoy": m.decoy_hits, "expected": m.expected, "reported": m.reported,
                            "missed": m.missed, "false_positives": m.false_positives, "unmapped": m.unmapped, "decoys": m.decoy_details,
                            "raw": f"results/{rd.name}/{a.name}/{safe(gt.input_id)}.raw.json"})
                n += 1
                if n >= cap:
                    break
    return out


def cmd_status(args):
    ads = select_adapters("all")
    for a in ads:
        ok, why = a.available()
        print(f"{a.name:18s} {'OK ' if ok else 'NO '} {a.version if ok else why}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--steps"); b.add_argument("--with-libs", action="store_true")
    v = sub.add_parser("verify"); v.add_argument("--steps"); v.add_argument("--with-libs", action="store_true"); v.add_argument("--integrity-only", action="store_true"); v.add_argument("--workdir")
    r = sub.add_parser("run")
    r.add_argument("--tools", default="all"); r.add_argument("--split", default="all", choices=["public", "holdout", "all"])
    r.add_argument("--jobs", type=int, default=4); r.add_argument("--timeout", type=int, default=180); r.add_argument("--limit", type=int)
    r.add_argument("--stride", help="tool=K,... run every K-th input for slow tools"); r.add_argument("--twice", action="store_true")
    r.add_argument("--run-id"); r.add_argument("--force", action="store_true"); r.add_argument("--twice-stride", type=int, default=1, help="with --twice: repeat only every N-th input (by hash)")
    s = sub.add_parser("score"); s.add_argument("--run"); s.add_argument("--non-security", default="include", choices=["include", "exclude"])
    p = sub.add_parser("report"); p.add_argument("--run"); p.add_argument("--rescore", action="store_true")
    sub.add_parser("status")
    bm = sub.add_parser("benchmark", help="unattended: preflight, incremental build, resumable run of all tools, score, report")
    bm.add_argument("--tools", default="all"); bm.add_argument("--categories", default=""); bm.add_argument("--splits", default="all", choices=["public", "holdout", "all"])
    bm.add_argument("--sample", type=int, default=0, help="stratified deterministic smoke subset of N inputs"); bm.add_argument("--jobs", type=int, default=4); bm.add_argument("--timeout", type=int, default=0)
    bm.add_argument("--types", default="", help="only these input types (native-elf,go,negative,...)"); bm.add_argument("--per-type", type=int, default=0, help="deterministic N inputs from each input type")
    bm.add_argument("--rebuild", action="store_true"); bm.add_argument("--no-build", action="store_true"); bm.add_argument("--fresh", action="store_true", help="ignore and clear cached tool results")
    bm.add_argument("--label", default=""); bm.add_argument("--det-sample", type=int, default=40, help="inputs per tool run twice for the determinism check")
    bm.add_argument("--no-caps", action="store_true", help="do not cap slow tools to a stratified subset"); bm.add_argument("--non-security", default="include", choices=["include", "exclude"])
    bm.add_argument("--containers", type=int, default=3, help="bin-analyzer containers scanning in parallel (default 3)")
    bm.add_argument("--ghidra", default="on", choices=["on", "off"], help="Ghidra deep mode = call-site parameters for native and Go binaries (default on)")
    bm.add_argument("--layers", default="", help="only inputs of these layers, e.g. L1,L7")
    rs = sub.add_parser("rescore", help="re-score a stored run (re-normalises raw output; no tool is re-run) and rewrite its report"); rs.add_argument("run", nargs="?", default="latest"); rs.add_argument("--non-security", default="include", choices=["include", "exclude"])
    cv = sub.add_parser("csv", help="per-input CSVs (one per scanner), summary.csv and side_by_side.csv into results/<run>/csv/"); cv.add_argument("run", nargs="?", default="latest")
    cp = sub.add_parser("compare", help="delta table between two runs"); cp.add_argument("run_a"); cp.add_argument("run_b"); cp.add_argument("--tool", default="bin-analyzer"); cp.add_argument("--limit", type=int, default=25)
    a = sub.add_parser("all"); a.add_argument("--tools", default="all")
    args = ap.parse_args()
    if args.cmd == "build": cmd_build(args)
    elif args.cmd == "verify": cmd_verify(args)
    elif args.cmd == "run": cmd_run(args)
    elif args.cmd == "score": cmd_score(args)
    elif args.cmd == "report": cmd_report(args)
    elif args.cmd == "status": cmd_status(args)
    elif args.cmd == "benchmark":
        os.environ["BIN_ANALYZER_CONTAINERS"] = str(args.containers)
        os.environ["BENCH_GHIDRA"] = "1" if args.ghidra == "on" else "0"
        import benchmark
        rd = benchmark.run_benchmark(args)
        benchmark.score_and_report(rd, args.non_security)
    elif args.cmd == "rescore":
        import benchmark
        rdp = latest_run() if args.run == "latest" else (Path(args.run) if Path(args.run).exists() else ROOT / "results" / args.run)
        benchmark.score_and_report(rdp, args.non_security)
    elif args.cmd == "csv":
        from scorer.csv_export import export_run
        rdp = latest_run() if args.run == "latest" else (Path(args.run) if Path(args.run).exists() else ROOT / "results" / args.run)
        print(f"wrote {export_run(rdp)}")
    elif args.cmd == "compare":
        from scorer.compare import compare
        def resolve(x):
            p = Path(x)
            if x == "latest":
                return latest_run()
            return p if p.exists() else ROOT / "results" / x
        print(compare(resolve(args.run_a), resolve(args.run_b), args.tool, args.limit))
    elif args.cmd == "all":
        cmd_build(argparse.Namespace(steps=None, with_libs=False))
        cmd_verify(argparse.Namespace(steps=None, with_libs=False, integrity_only=False, workdir=None))
        cmd_run(argparse.Namespace(tools=a.tools, split="all", jobs=4, timeout=180, limit=None, stride=None, twice=False, twice_stride=1, run_id=None, force=False))
        cmd_score(argparse.Namespace(run=None, non_security="include"))
        cmd_report(argparse.Namespace(run=None, rescore=False))


if __name__ == "__main__":
    main()
