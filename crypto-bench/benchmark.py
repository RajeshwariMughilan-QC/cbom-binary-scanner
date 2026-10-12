"""Unattended benchmark pipeline:  preflight -> incremental build/verify -> resumable parallel tool runs -> score -> report.

    python runner.py benchmark [--tools a,b] [--categories c,d] [--splits public|holdout|all] [--sample N] [--jobs N] [--timeout S]
                               [--rebuild] [--fresh] [--no-build] [--cbom-scan-path DIR | --scanner-ref GITREF] [--label TEXT] [--det-sample N]

Results are cached per (tool version fingerprint, input sha256) in results/cache/, so a crash or a re-run only does new work; each run
gets results/<run_id>/ (hard links into the cache, meta.json, scores.json, per_input.jsonl) and report/<run_id>/ (+ report/latest).
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from scorer.scoring import in_scope, load_ground_truth, safe, score_run  # noqa: E402
from scorer.vocabulary import Vocabulary  # noqa: E402

TOOL_LIMITS = {   # default per-tool timeout (s) and parallelism cap (0 = --jobs)
    "capa": (240, 3), "cryptoanalysis": (240, 2), "cryptoguard": (180, 2), "sslyze": (280, 2), "testssl.sh": (300, 2), "ssh-audit": (90, 3),
    "cbomkit-theia": (120, 4), "syft": (120, 4), "cve-bin-tool": (120, 3), "signsrch": (120, 4), "yara-findcrypt": (120, 0), "cbom-scan": (180, 0),
}


TOOL_CAPS = {"capa": 400, "testssl.sh": 30}   # inputs per tool per run (stratified, deterministic); vivisect-based capa needs ~40 s per binary


def log(msg: str):
    print(msg, flush=True)


# ----------------------------------------------------------------------------------------------------------- preflight
def disk_free_gb(path: Path) -> float:
    return shutil.disk_usage(path).free / 1e9


def wsl_up() -> bool:
    try:
        r = subprocess.run(["wsl", "-d", "Ubuntu", "-u", "root", "--", "true"], capture_output=True, timeout=60)
        return r.returncode == 0
    except Exception:
        return False


def preflight(adapters, want_wsl: bool) -> Dict[str, Any]:
    info = {"disk_free_gb": {"repo": round(disk_free_gb(ROOT), 1)}, "wsl_up": wsl_up() if want_wsl else None, "tools": []}
    log(f"preflight: disk free {info['disk_free_gb']['repo']} GB on the repo drive; WSL {'up' if info['wsl_up'] else ('DOWN' if want_wsl else 'not needed')}")
    for a in adapters:
        if a.env == "wsl" and not info["wsl_up"]:
            ok, why = False, "WSL is not running"
        else:
            ok, why = a.available()
        d = {"name": a.name, "available": ok, "reason": why, "categories": a.categories, "version": a.version if ok else None, "env": a.env}
        info["tools"].append(d)
        log(f"  {'run ' if ok else 'SKIP'} {a.name:16s} {(a.version if ok else why)[:110]}")
    if info["disk_free_gb"]["repo"] < 5:
        log("WARNING: less than 5 GB free; results may fail to write")
    return info


# ----------------------------------------------------------------------------------------------------------- build
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def ensure_built(rebuild: bool, no_build: bool) -> Dict[str, Any]:
    """incremental: rebuild only when forced, when manifest entries have no input file, or when a file's hash differs from the manifest."""
    man_p = ROOT / "manifest.json"
    st: Dict[str, Any] = {"action": "none"}
    if rebuild or not man_p.exists():
        if no_build:
            sys.exit("no manifest and --no-build given")
        log("build: forced rebuild (generators + finalize)")
        subprocess.run([sys.executable, str(ROOT / "runner.py"), "build"], check=True)
        st["action"] = "rebuilt"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    cache_p = ROOT / "build" / "hash_cache.json"
    cache = json.loads(cache_p.read_text()) if cache_p.exists() else {}
    missing, bad, hashed = [], [], 0
    for it in man["inputs"]:
        p = ROOT / "inputs" / it["path"]
        if not p.exists():
            missing.append(it["id"])
            continue
        stt = p.stat()
        key = [stt.st_mtime_ns, stt.st_size]
        c = cache.get(it["path"])
        if not c or c[:2] != key:
            c = key + [sha256_file(p)]
            cache[it["path"]] = c
            hashed += 1
        if c[2] != it["sha256"]:
            bad.append(it["id"])
    cache_p.parent.mkdir(exist_ok=True)
    cache_p.write_text(json.dumps(cache))
    log(f"build: {len(man['inputs'])} manifest inputs, {len(missing)} missing, {len(bad)} hash differences ({hashed} files hashed this time)")
    if missing and not no_build:
        log("build: inputs missing -> running generators (this can take a long time; libraries are cached in WSL)")
        subprocess.run([sys.executable, str(ROOT / "runner.py"), "build"], check=True)
        st["action"] = "rebuilt-missing"
    elif bad and not no_build:
        log("build: hash differences -> refreshing manifest from the current inputs is NOT done automatically; run `runner.py verify` (non-reproducible inputs are listed there)")
    st.update(missing=len(missing), hash_differences=len(bad))
    return st


# ----------------------------------------------------------------------------------------------------------- selection
def stratified_sample(gts, n: int, seed: str = "bench-sample-v1"):
    by_type: Dict[str, List[str]] = {}
    for iid, g in gts.items():
        by_type.setdefault(g.type, []).append(iid)
    total = len(gts)
    chosen: List[str] = []
    for t, ids in sorted(by_type.items()):
        k = max(1, round(n * len(ids) / total))
        ids = sorted(ids, key=lambda i: hashlib.sha1((seed + i).encode()).hexdigest())
        chosen += ids[:k]
    return set(chosen)


# ----------------------------------------------------------------------------------------------------------- scanner checkout
def prepare_scanner(path: str | None, ref: str | None) -> Dict[str, str]:
    if ref:
        repo = ROOT.parent
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", ref], capture_output=True, text=True, check=True).stdout.strip()
        wt = ROOT / "build" / "scanner" / sha
        if not wt.exists():
            subprocess.run(["git", "-C", str(repo), "worktree", "add", "--detach", str(wt), ref], check=True, capture_output=True)
        path = str(wt)
    if path:
        os.environ["CBOM_SCAN_REPO"] = str(Path(path).resolve())
        return {"scanner_path": os.environ["CBOM_SCAN_REPO"], "scanner_ref": ref or ""}
    os.environ.pop("CBOM_SCAN_REPO", None)
    return {"scanner_path": str(ROOT.parent), "scanner_ref": ""}


# ----------------------------------------------------------------------------------------------------------- the run
def fingerprint(a) -> str:
    return hashlib.sha1(f"{a.name}|{a.version}|{a.max_bytes}|{','.join(a.categories)}".encode()).hexdigest()[:12]


def run_benchmark(args) -> Path:
    t_start = time.time()
    from adapters import all_adapters, by_name
    ads = all_adapters() if args.tools == "all" else by_name(args.tools.split(","))
    scanner = prepare_scanner(args.cbom_scan_path, args.scanner_ref)
    pre = preflight(ads, want_wsl=any(a.env == "wsl" for a in ads))
    usable = [a for a, d in zip(ads, pre["tools"]) if d["available"]]
    build = ensure_built(args.rebuild, args.no_build)
    splits = ["public", "holdout"] if args.splits == "all" else [args.splits]
    gts = load_ground_truth(ROOT, splits)
    if args.categories:
        cs = set(args.categories.split(","))
        gts = {i: g for i, g in gts.items() if cs & set(g.categories)}
    if args.sample:
        keep = stratified_sample(gts, args.sample)
        gts = {i: g for i, g in gts.items() if i in keep}
    run_id = time.strftime("run_%Y%m%d_%H%M%S") + (f"_{args.label}" if args.label else "")
    rd = ROOT / "results" / run_id
    rd.mkdir(parents=True, exist_ok=True)
    cache_root = ROOT / "results" / "cache"
    if args.fresh:
        for a in usable:
            shutil.rmtree(cache_root / a.name, ignore_errors=True)
    tasks = []
    capped: Dict[str, int] = {}
    for a in usable:
        (rd / a.name).mkdir(exist_ok=True)
        fp = fingerprint(a)
        (cache_root / a.name / fp).mkdir(parents=True, exist_ok=True)
        ids = sorted(i for i, g in gts.items() if in_scope(a, g))
        cap = 0 if args.no_caps else TOOL_CAPS.get(a.name, 0)
        if cap and len(ids) > cap:
            sub = {i: gts[i] for i in ids}
            keep = stratified_sample(sub, cap, seed="cap-" + a.name)
            ids = [i for i in ids if i in keep]
            capped[a.name] = cap
        det = set(sorted(ids, key=lambda i: hashlib.sha1(("det" + i).encode()).hexdigest())[:args.det_sample])
        for i in ids:
            tasks.append((a, gts[i], fp, i in det))
    (rd / "inputs.json").write_text(json.dumps(sorted(gts)), encoding="utf-8")
    total = len(tasks)
    log(f"run {run_id}: {total} (tool,input) pairs over {len(usable)} tools; jobs {args.jobs}; sample {args.sample or 'all'}; splits {splits}")
    # Scheduling: one worker pool per tool, sized to that tool's parallelism cap, plus one global slot pool of
    # --jobs for actual tool executions. A slow tool (capa) can then only fill its own pool and never holds the
    # workers other tools need (before, every --jobs worker could sit waiting for a capa slot).
    limit = {a.name: (args.jobs if not TOOL_LIMITS.get(a.name, (0, 0))[1] else min(args.jobs, TOOL_LIMITS[a.name][1])) for a in usable}
    slots = threading.Semaphore(args.jobs)
    running: Dict[str, int] = {a.name: 0 for a in usable}
    left: Dict[str, int] = {a.name: 0 for a in usable}
    for t in tasks:
        left[t[0].name] += 1
    counters = {"cached": 0, "ran": 0, "err": 0, "done": 0}
    lock = threading.Lock()
    # Several input ids can share one sha256 (identical bytes), so two workers can target the same cache
    # file at once; on Windows the concurrent replace/link then fails with WinError 5/32/2. One lock per
    # (tool, sha256) makes the second worker wait and take the cached result instead.
    key_locks: dict = {}

    def key_lock(key):
        with lock:
            return key_locks.setdefault(key, threading.Lock())

    def work(t):
        a, g, fp, det = t
        with key_lock((a.name, g.sha256)):
            return _work(a, g, fp, det)

    def _work(a, g, fp, det):
        cpath = cache_root / a.name / fp / (g.sha256 + ".raw.json")
        link = rd / a.name / (safe(g.input_id) + ".raw.json")
        timeout = args.timeout or TOOL_LIMITS.get(a.name, (a.default_timeout, 0))[0]
        if cpath.exists() and (not det or json.loads(cpath.read_text(encoding="utf-8")).get("extra", {}).get("det_checked")):
            kind = "cached"
        else:
            with slots:
                with lock:
                    running[a.name] += 1
                try:
                    d = _execute(a, g, det, timeout)
                finally:
                    with lock:
                        running[a.name] -= 1
                tmp = cpath.with_name(cpath.name + f".{threading.get_ident()}.tmp")
                tmp.write_text(json.dumps(d), encoding="utf-8")
                os.replace(tmp, cpath)
            kind = "ran"
        if link.exists():
            link.unlink()
        try:
            os.link(cpath, link)
        except OSError:
            shutil.copyfile(cpath, link)
        with lock:
            counters[kind] += 1
            counters["done"] += 1
            left[a.name] -= 1
        return a.name, g.input_id

    def _execute(a, g, det, timeout):
        wd = ROOT / "build" / "work" / a.name / safe(g.input_id)
        raw = a.run(ROOT / "inputs" / g.input_id, wd, timeout)
        d = raw.to_json()
        if det:
            raw2 = a.run(ROOT / "inputs" / g.input_id, wd, timeout)
            v = Vocabulary()
            from scorer.scoring import tool_output_to_json
            n1 = json.dumps(tool_output_to_json(a.normalise(raw, v)), sort_keys=True) if raw.ok else (raw.error or raw.skipped or "x")
            n2 = json.dumps(tool_output_to_json(a.normalise(raw2, v)), sort_keys=True) if raw2.ok else (raw2.error or raw2.skipped or "x")
            d["extra"].update(nondeterministic=n1 != n2, stdout_differs=raw.stdout != raw2.stdout, det_checked=True, second_run_s=raw2.duration_s)
        shutil.rmtree(wd, ignore_errors=True)
        return d

    last = [time.time()]
    pools = {a.name: cf.ThreadPoolExecutor(limit[a.name], thread_name_prefix=a.name) for a in usable}
    try:
        futs = [pools[t[0].name].submit(work, t) for t in tasks]
        for fut in cf.as_completed(futs):
            try:
                fut.result()
            except Exception as e:  # a crashed task must not stop the run
                with lock:
                    counters["err"] += 1
                    counters["done"] += 1
                log(f"  task error: {type(e).__name__}: {str(e)[:120]}")
            if time.time() - last[0] > 45 or counters["done"] == total:
                last[0] = time.time()
                el = time.time() - t_start
                rate = counters["ran"] / el if el else 0
                eta = (total - counters["done"]) / rate if rate > 0 else 0
                with lock:
                    busy = ", ".join(f"{k} {v} ({left[k]} left)" for k, v in running.items() if v)
                log(f"  [{counters['done']}/{total}] ran {counters['ran']} cached {counters['cached']} task-errors {counters['err']}  elapsed {el:.0f}s  eta {eta:.0f}s"
                    + (f"  | running: {busy}" if busy else ""))
    finally:
        for p_ in pools.values():
            p_.shutdown(wait=True, cancel_futures=True)
    meta = {"run_id": run_id, "label": args.label or "", "command": " ".join(sys.argv), "tools": pre["tools"], "splits": splits, "categories": args.categories or "", "sample": args.sample or 0,
            "jobs": args.jobs, "timeout_override": args.timeout, "det_sample": args.det_sample, "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t_start)), "wall_s": round(time.time() - t_start),
            "host": "Windows 11 + WSL2 Ubuntu 24.04", "build": build, "preflight": {k: v for k, v in pre.items() if k != "tools"}, **scanner, "counters": counters, "tool_caps": capped}
    (rd / "meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    (ROOT / "results" / "LATEST").write_text(run_id)
    return rd


def score_and_report(rd: Path, non_security: str = "include") -> Path:
    """score the run, write scores.json / per_input.jsonl / scores.csv and report/<run_id>/ (+ report/latest)."""
    from adapters import all_adapters
    from scorer.report import render_csv, render_html, render_markdown
    meta = json.loads((rd / "meta.json").read_text(encoding="utf-8"))
    vocab = Vocabulary()
    ads = [a for a in all_adapters() if any(t["name"] == a.name and t["available"] for t in meta["tools"])]
    for a in ads:
        a._version = next(t["version"] for t in meta["tools"] if t["name"] == a.name)
    only = set(json.loads((rd / "inputs.json").read_text(encoding="utf-8"))) if (rd / "inputs.json").exists() else None
    scores = score_run(ROOT, rd, ads, vocab, splits=meta["splits"], non_security=non_security, only=only)
    per_input = scores.pop("_per_input")
    # restrict totals to what was run when sampled
    (rd / "scores.json").write_text(json.dumps(scores, indent=1), encoding="utf-8")
    (rd / "per_input.jsonl").write_text("\n".join(json.dumps(r) for r in per_input), encoding="utf-8")
    out = ROOT / "report" / rd.name
    out.mkdir(parents=True, exist_ok=True)
    from runner import gt_stats  # late import: runner imports this module
    md = render_markdown(scores, meta, gt_stats(meta["splits"]), per_input)
    (out / "summary.md").write_text(md, encoding="utf-8")
    drill = []
    cap: Dict[str, int] = {}
    for r in per_input:
        if r.get("status") == "ok" and ((r["par"][1] + r["par"][2]) or r.get("decoys")) and cap.get(r["tool"], 0) < 250:
            cap[r["tool"]] = cap.get(r["tool"], 0) + 1
            drill.append({"tool": r["tool"], "input": r["input"], "fp": r["par"][1], "fn": r["par"][2], "decoy": len(r.get("decoys") or []), "expected": r["expected"], "reported": r["reported"],
                          "missed": r["missed"], "false_positives": r["false_positives"], "unmapped": r["unmapped"], "decoys": r["decoys"], "raw": f"../../results/{rd.name}/{r['tool']}/{safe(r['input'])}.raw.json"})
    (out / "index.html").write_text(render_html(md, drill), encoding="utf-8")
    (out / "scores.csv").write_text(render_csv(scores), encoding="utf-8")
    shutil.copyfile(rd / "per_input.jsonl", out / "per_input.jsonl")
    latest = ROOT / "report" / "latest"
    shutil.rmtree(latest, ignore_errors=True)
    shutil.copytree(out, latest)
    log(f"scored; report: {out / 'summary.md'}")
    for tool, t in scores["tools"].items():
        o = t["overall"]
        log(f"  {tool:16s} processed {o['processed']}/{t['inputs_in_scope']}  alg P/R/F1 {o['algorithm']['precision']}/{o['algorithm']['recall']}/{o['algorithm']['f1']}  errors {o['errors']} timeouts {o['timeouts']} decoys {o['decoy_hits']}")
    return out
