"""Compare two runs: per category / metric deltas with regressions flagged, and newly missed / newly found inputs for one tool."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

METRICS = [("family", "f1"), ("algorithm", "precision"), ("algorithm", "recall"), ("algorithm", "f1"), ("parameters", "f1")]
EPS = 0.005


def load(run_dir: Path):
    scores = json.loads((run_dir / "scores.json").read_text(encoding="utf-8"))
    per = {}
    p = run_dir / "per_input.jsonl"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            per[(r["tool"], r["input"])] = r
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8")) if (run_dir / "meta.json").exists() else {}
    return scores, per, meta


def _slice_rows(t: Dict[str, Any]):
    yield "ALL", t["overall"]
    for k, v in t["by_category"].items():
        yield k, v


def _fmt(x: Optional[float]) -> str:
    return "-" if x is None else f"{x:.3f}"


def compare(run_a: Path, run_b: Path, tool: str = "bin-analyzer", limit: int = 25) -> str:
    sa, pa, ma = load(run_a)
    sb, pb, mb = load(run_b)
    out: List[str] = []
    out.append(f"A = {run_a.name} ({ma.get('label', '')}; {', '.join(t['name'] + ' ' + str(t.get('version')) for t in ma.get('tools', []) if t['name'] == tool)})")
    out.append(f"B = {run_b.name} ({mb.get('label', '')}; {', '.join(t['name'] + ' ' + str(t.get('version')) for t in mb.get('tools', []) if t['name'] == tool)})")
    out.append("")
    regress = 0
    for t in sorted(set(sa["tools"]) & set(sb["tools"])):
        rows = []
        da, db = dict(_slice_rows(sa["tools"][t])), dict(_slice_rows(sb["tools"][t]))
        for cat in da:
            if cat not in db:
                continue
            cells, flag = [], ""
            for lvl, m in METRICS:
                x, y = da[cat][lvl][m], db[cat][lvl][m]
                d = None if x is None or y is None else y - x
                mark = ""
                if d is not None and d < -EPS:
                    mark, flag = " !!", "REGRESSION"
                    regress += 1
                elif d is not None and d > EPS:
                    mark = " +"
                cells.append(f"{_fmt(x)}>{_fmt(y)}{mark}")
            hits = f"{da[cat]['decoy_hits']}>{db[cat]['decoy_hits']}"
            cov = f"{_fmt(da[cat]['coverage'])}>{_fmt(db[cat]['coverage'])}"
            rows.append((cat, cells, hits, cov, flag))
        out.append(f"## {t}")
        out.append("| category | fam F1 | alg P | alg R | alg F1 | par F1 | decoy hits | coverage | |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for cat, cells, hits, cov, flag in rows:
            out.append(f"| {cat} | " + " | ".join(cells) + f" | {hits} | {cov} | {flag} |")
        out.append("")
    # per-input movement for the tool under test
    newly_missed, newly_found = [], []
    for (tl, inp), rb in pb.items():
        if tl != tool or (tool, inp) not in pa:
            continue
        ra = pa[(tool, inp)]
        if ra.get("status") != "ok" or rb.get("status") != "ok":
            continue
        a_fn, b_fn = ra["alg"][2], rb["alg"][2]
        a_fp, b_fp = ra["alg"][1], rb["alg"][1]
        if b_fn > a_fn or b_fp > a_fp:
            newly_missed.append((inp, f"fn {a_fn}>{b_fn}, fp {a_fp}>{b_fp}", sorted(set(rb.get("missed", [])) - set(ra.get("missed", []))), sorted(set(rb.get("false_positives", [])) - set(ra.get("false_positives", [])))))
        if b_fn < a_fn or b_fp < a_fp:
            newly_found.append((inp, f"fn {a_fn}>{b_fn}, fp {a_fp}>{b_fp}", sorted(set(ra.get("missed", [])) - set(rb.get("missed", []))), sorted(set(ra.get("false_positives", [])) - set(rb.get("false_positives", [])))))
    out.append(f"## {tool}: inputs that got worse ({len(newly_missed)}) - newly missed items / newly false-positive items")
    for inp, d, m, fp in newly_missed[:limit]:
        out.append(f"- `{inp}` {d}; newly missed: {', '.join(m) or '-'}; newly false: {', '.join(fp) or '-'}")
    out.append(f"\n## {tool}: inputs that got better ({len(newly_found)})")
    for inp, d, m, fp in newly_found[:limit]:
        out.append(f"- `{inp}` {d}; newly found: {', '.join(m) or '-'}; false positives gone: {', '.join(fp) or '-'}")
    out.append(f"\nregressions flagged: {regress} metric cells")
    return "\n".join(out)
