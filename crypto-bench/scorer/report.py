"""Markdown + HTML + CSV report (spec section 10).  The coverage matrix is printed before every aggregate; there is no overall ranking."""
from __future__ import annotations

import csv
import html
import io
from collections import Counter, defaultdict
from typing import Any, Dict, List

CAUSE_ORDER = ["packed", "obfuscated", "custom-implementation", "ambiguous-pair", "xor-encoded", "linked-only-variant", "inlined-constants", "decoy",
               "stripped", "static-link", "lto", "hw-crypto-off", "dynamic-link"]
HARD_ROWS = ["unstripped", "stripped", "static-link", "dynamic-link", "packed", "obfuscated", "custom-implementation", "ambiguous-pair", "xor-encoded", "inlined-constants",
             "linked-only-variant", "lto", "hw-crypto-off", "decoy", "O0", "O2", "O3", "Os"]


def f(x, pct=False):
    if x is None:
        return "-"
    return f"{x * 100:.1f}%" if pct else f"{x:.2f}"


def prf_cells(d):
    return [f(d["precision"]), f(d["recall"]), f(d["f1"])]


def md_table(header: List[str], rows: List[List[Any]]) -> str:
    if not rows:
        return "_no data_\n"
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out) + "\n"


def cause_of(row) -> str:
    tags = set(row.get("tags") or [])
    for c in CAUSE_ORDER:
        if c in tags or (c == "decoy" and row.get("negative")):
            return c
    return row.get("type") or "other"


def render_markdown(scores: Dict[str, Any], meta: Dict[str, Any], gt_stats: Dict[str, Any], per_input: List[Dict[str, Any]] | None = None, topn: int = 12) -> str:
    per_input = per_input or []
    L: List[str] = []
    A = L.append
    A("# Cryptography detection benchmark - report\n")
    A(f"Run `{meta.get('run_id')}`{(' (' + meta['label'] + ')') if meta.get('label') else ''}; answer key **{meta.get('gt_version', 'current')}**; splits scored: {', '.join(meta.get('splits', []))}; jobs {meta.get('jobs')}; "
      f"sample: {meta.get('sample') or 'all inputs'}; non-security usage scored **{scores.get('non_security')}**; started {meta.get('started')}; wall {meta.get('wall_s', '?')} s.\n")
    if meta.get("tool_caps"):
        A("Slow tools were run on a stratified deterministic subset: " + ", ".join(f"{k} capped at {v} inputs" for k, v in meta["tool_caps"].items()) + " (their coverage below is therefore below 100%; rerun with --no-caps for all).\n")
    A("**Read the coverage matrix first.** Every aggregate is computed only over inputs in categories the tool claims; there is no overall ranking. "
      "`-` means not measurable (zero denominator), never a perfect score. Names the vocabulary cannot place are *unmapped*: excluded from precision and counted per row; tool labels the adapter documents as *non-crypto* (compression, encoding tables) or as crypto-related *without an algorithm* (hash padding, a prime table, a CryptoAPI import) have their own columns and are also unscored. "
      "Tool errors, timeouts and size skips are their own metric (section 8) and are never scored as `found nothing`.\n")
    A("## 0. Benchmark contents\n")
    A(md_table(["measure", "value"], [[k, v] for k, v in gt_stats.items()]))
    A("## 1. Tools\n")
    rows = []
    for t in meta.get("tools", []):
        rows.append([t["name"], t.get("version") or "-", "ran" if t["available"] else "SKIPPED", t.get("reason") or "", ", ".join(t.get("categories", []))])
    A(md_table(["tool", "version", "status", "why skipped", "claimed categories"], rows))
    A("## 2. Coverage matrix (processed / inputs in scope; `.` = category not claimed)\n")
    cats = sorted(scores["category_totals"])
    rows = []
    for tool, row in scores["coverage_matrix"].items():
        rows.append([tool] + [(f"{row[c]['processed']}/{row[c]['in_scope']}" if row[c]["claims"] else ".") for c in cats])
    A(md_table(["tool"] + [f"{c} ({scores['category_totals'][c]})" for c in cats], rows))
    A("## 3. Precision / recall / F1 per tool and category (family, algorithm, parameters)\n")
    for tool, t in scores["tools"].items():
        o = t["overall"]
        A(f"### {tool} {t['version']}\n")
        A(f"In scope {t['inputs_in_scope']} inputs; processed {o['processed']} (coverage {f(o['coverage'], True)}).\n")
        rows = []
        for c, a in list(t["by_category"].items()) + [("**all claimed**", o)]:
            rows.append([c, a["processed"], f(a["coverage"], True)] + prf_cells(a["family"]) + prf_cells(a["algorithm"]) + prf_cells(a["parameters"]) + [f(a["param_accuracy"]["accuracy"], True), a["unmapped_findings"], a.get("non_crypto_findings", 0), a.get("crypto_no_algorithm_findings", 0)])
        A(md_table(["category", "n", "cov", "fam P", "fam R", "fam F1", "alg P", "alg R", "alg F1", "par P", "par R", "par F1", "param acc", "unmapped", "non-crypto", "no alg"], rows))
        A("by input type\n\n" + md_table(["type", "n", "alg P", "alg R", "alg F1", "par P", "par R", "par F1"], [[ty, a["processed"]] + prf_cells(a["algorithm"]) + prf_cells(a["parameters"]) for ty, a in t["by_type"].items()]))
    A("## 4. Hard cases (algorithm level, by build condition)\n")
    rows = []
    for tool, t in scores["tools"].items():
        for tag in HARD_ROWS:
            a = t["by_tag"].get(tag)
            if a and a["processed"]:
                rows.append([tool, tag, a["processed"]] + prf_cells(a["algorithm"]) + [a["decoy_hits"]])
    A(md_table(["tool", "slice", "n", "alg P", "alg R", "alg F1", "decoy hits"], rows))
    A("## 5. Decoy hits (reported `must_not_report` item or config-disabled algorithm; weight 2)\n")
    rows = []
    for tool, t in scores["tools"].items():
        neg = t["by_tag"].get("decoy", {})
        rows.append([tool, t["overall"]["decoy_hits"], t["overall"]["decoy_penalty"], neg.get("processed", 0), neg.get("decoy_hits", 0), neg.get("algorithm", {}).get("fp", 0)])
    A(md_table(["tool", "decoy hits", "penalty", "negative inputs processed", "decoy hits on them", "false-positive algorithms on them"], rows))
    hits = Counter()
    for r in per_input:
        for d in r.get("decoys") or []:
            hits[(r["tool"], d.split(" hit decoy ")[-1])] += 1
    A("most frequent decoy hits\n\n" + md_table(["tool", "decoy", "count"], [[t, d, n] for (t, d), n in hits.most_common(15)]))
    A("## 6. Usage accuracy (called vs linked-only) and parameter accuracy\n")
    rows = []
    for tool, t in scores["tools"].items():
        u = t["overall"]["usage"]
        rows.append([tool, u["total"], u["reported"], u["correct"], f(u["accuracy"], True), f(u["accuracy_when_reported"], True), f(t["overall"]["param_accuracy"]["accuracy"], True)])
    A(md_table(["tool", "items with expected usage", "tool reported a usage", "correct", "accuracy", "accuracy when reported", "parameter accuracy"], rows))
    A("## 7. Weakness, library and version accuracy\n")
    rows = []
    for tool, t in scores["tools"].items():
        o = t["overall"]
        wk, lib = o["weakness"], o["library"]
        rows.append([tool, wk["tp"], wk["fp"], wk["fn"], f(wk["precision"]), f(wk["recall"]), lib["expected"], f(lib["name_accuracy"], True), f(lib["version_accuracy"], True)])
    A(md_table(["tool", "weak tp", "fp", "fn", "weak P", "weak R", "libs expected", "name acc", "version acc"], rows))
    A("## 8. Runtime, memory, errors, timeouts, determinism\n")
    rows = []
    for tool, t in scores["tools"].items():
        o = t["overall"]
        rows.append([tool, o["runtime_median_s"], o["runtime_p95_s"], o["peak_rss_median_mb"], o["peak_rss_max_mb"], o["inputs"], o["errors"], o["timeouts"], o["skipped"], len(o["nondeterministic_inputs"])])
    A(md_table(["tool", "p50 s", "p95 s", "p50 RSS MB", "max RSS MB", "in scope run", "errors", "timeouts", "skipped (size limit)", "non-deterministic"], rows))
    for tool, t in scores["tools"].items():
        nd = t["overall"]["nondeterministic_inputs"]
        if nd:
            A(f"non-deterministic inputs for {tool} (first 15 of {len(nd)}): " + ", ".join(f"`{i}`" for i in nd[:15]) + "\n")
    errs = Counter()
    for r in per_input:
        if r["status"] in ("error", "timeout"):
            errs[(r["tool"], r["status"], (r.get("message") or "")[:70])] += 1
    A("most frequent errors\n\n" + md_table(["tool", "status", "message", "count"], [[t, s, m, n] for (t, s, m), n in errs.most_common(12)]))
    A("## 9. Public vs holdout (a large gap suggests tuning to the public set)\n")
    rows = []
    for tool, t in scores["tools"].items():
        for sp in ("public", "holdout"):
            a = t["by_split"].get(sp)
            if a:
                rows.append([tool, sp, a["processed"]] + prf_cells(a["family"]) + prf_cells(a["algorithm"]) + prf_cells(a["parameters"]))
    A(md_table(["tool", "split", "n", "fam P", "fam R", "fam F1", "alg P", "alg R", "alg F1", "par P", "par R", "par F1"], rows))
    A("## 10. Top misses and false positives per tool (with root-cause bucket = most specific hard-case tag of the input)\n")
    for tool in scores["tools"]:
        rows_t = [r for r in per_input if r["tool"] == tool and r["status"] == "ok"]
        miss, fp = Counter(), Counter()
        mc, fc = defaultdict(Counter), defaultdict(Counter)
        for r in rows_t:
            c = cause_of(r)
            for m in r.get("missed") or []:
                miss[m] += 1
                mc[m][c] += 1
            for x in r.get("false_positives") or []:
                fp[x] += 1
                fc[x][c] += 1
        A(f"### {tool}\n")
        A("top misses\n\n" + md_table(["expected item", "count", "by root cause"], [[m, n, ", ".join(f"{c}:{k}" for c, k in mc[m].most_common(4))] for m, n in miss.most_common(topn)]))
        A("top false positives\n\n" + md_table(["reported item", "count", "by root cause"], [[m, n, ", ".join(f"{c}:{k}" for c, k in fc[m].most_common(4))] for m, n in fp.most_common(topn)]))
        un = Counter(u for r in rows_t for u in (r.get("unmapped") or []))
        A("most frequent unmapped names (reported by the tool, not in the vocabulary): " + ", ".join(f"`{k}` x{n}" for k, n in un.most_common(10)) + "\n")
        bucket = defaultdict(lambda: [0, 0, 0])
        for r in rows_t:
            c = cause_of(r)
            a = r.get("alg") or [0, 0, 0]
            for i in range(3):
                bucket[c][i] += a[i]
        A("algorithm-level totals by root-cause bucket\n\n" + md_table(["bucket", "tp", "fp", "fn"], [[k, *v] for k, v in sorted(bucket.items(), key=lambda kv: -(kv[1][1] + kv[1][2]))]))
    A("## 11. Per-input drill-down\n\nSee `index.html` (expected vs reported vs missed vs false positives, with a link to the tool's raw output) and `per_input.jsonl` for every input.\n")
    return "\n".join(L)


def render_csv(scores: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["tool", "slice_kind", "slice", "inputs", "processed", "errors", "timeouts", "skipped", "coverage", "level", "precision", "recall", "f1", "tp", "fp", "fn", "decoy_hits", "usage_accuracy", "param_accuracy", "unmapped"])
    for tool, t in scores["tools"].items():
        slices = [("overall", "all", t["overall"])] + [("category", k, v) for k, v in t["by_category"].items()] + [("type", k, v) for k, v in t["by_type"].items()] + \
                 [("split", k, v) for k, v in t["by_split"].items()] + [("tag", k, v) for k, v in t["by_tag"].items()]
        for kind, name, a in slices:
            for lvl in ("family", "algorithm", "parameters"):
                d = a[lvl]
                w.writerow([tool, kind, name, a["inputs"], a["processed"], a["errors"], a["timeouts"], a["skipped"], a["coverage"], lvl, d["precision"], d["recall"], d["f1"], d["tp"], d["fp"], d["fn"],
                            a["decoy_hits"], a["usage"]["accuracy"], a["param_accuracy"]["accuracy"], a["unmapped_findings"]])
    return out.getvalue()


def render_html(md: str, drill: List[Dict[str, Any]]) -> str:
    body: List[str] = []
    table: List[str] = []

    def flush():
        if not table:
            return
        rows = [[c.strip() for c in r.strip().strip("|").split("|")] for r in table if not set(r.replace("|", "").strip()) <= set("-")]
        t = ["<table>"]
        for i, r in enumerate(rows):
            tag = "th" if i == 0 else "td"
            t.append("<tr>" + "".join(f"<{tag}>{html.escape(c)}</{tag}>" for c in r) + "</tr>")
        t.append("</table>")
        body.append("".join(t))
        table.clear()

    for line in md.splitlines():
        if line.startswith("|"):
            table.append(line)
            continue
        flush()
        if line.startswith("### "):
            body.append(f"<h3>{html.escape(line[4:])}</h3>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.strip():
            body.append(f"<p>{html.escape(line).replace('**', '')}</p>")
    flush()
    body.append("<h2>Per-input drill-down (inputs with any miss, false positive or decoy hit; capped per tool)</h2>")
    for d in drill:
        body.append(f"<details><summary>{html.escape(d['tool'])} - {html.escape(d['input'])} (fp {d['fp']}, fn {d['fn']}, decoy {d['decoy']})</summary>"
                    f"<pre>expected: {html.escape(', '.join(d['expected']))}\nreported: {html.escape(', '.join(d['reported']))}\nmissed: {html.escape(', '.join(d['missed']))}\n"
                    f"false positives: {html.escape(', '.join(d['false_positives']))}\nunmapped: {html.escape(', '.join(d['unmapped']))}\ndecoys: {html.escape('; '.join(d['decoys']))}\n"
                    f"raw output: {html.escape(d['raw'])}</pre></details>")
    css = ("body{font:14px system-ui,sans-serif;margin:2rem;max-width:1500px}table{border-collapse:collapse;margin:1rem 0;font-size:12px}"
           "td,th{border:1px solid #ccc;padding:2px 6px;text-align:right}th{background:#eee}td:first-child,th:first-child{text-align:left}pre{background:#f6f6f6;padding:8px;white-space:pre-wrap}")
    return f"<!doctype html><html><head><meta charset='utf-8'><title>crypto-bench report</title><style>{css}</style></head><body>{''.join(body)}</body></html>"
