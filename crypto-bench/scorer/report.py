"""Markdown + HTML report (spec section 10).  The coverage matrix is printed before every aggregate."""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, List


def f(x, pct=False):
    if x is None:
        return "-"
    return f"{x * 100:.1f}%" if pct else f"{x:.2f}"


def prf_cells(d):
    return [f(d["precision"]), f(d["recall"]), f(d["f1"])]


def md_table(header: List[str], rows: List[List[Any]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out) + "\n"


def render_markdown(scores: Dict[str, Any], meta: Dict[str, Any], gt_stats: Dict[str, Any]) -> str:
    L: List[str] = []
    A = L.append
    A("# Cryptography detection benchmark - report\n")
    A(f"Run `{meta.get('run_id')}`; non-security usage scored **{scores.get('non_security')}**; jobs={meta.get('jobs')}; splits scored: {', '.join(meta.get('splits', []))}.\n")
    A("**Read the coverage matrix first.** Every aggregate below is computed only over inputs in categories the tool claims, "
      "and no table here is an overall ranking. Unmapped findings (names the vocabulary cannot place) are excluded from precision and counted in their own column.\n")
    A("## 0. Benchmark contents\n")
    A(md_table(["measure", "value"], [[k, v] for k, v in gt_stats.items()]))
    A("## 1. Tools and availability\n")
    rows = []
    for t in meta.get("tools", []):
        rows.append([t["name"], t.get("version") or "-", "yes" if t["available"] else "NO", t.get("reason") or "", ", ".join(t.get("categories", [])) if t["available"] else ""])
    A(md_table(["tool", "version", "ran", "note", "claimed categories"], rows))
    A("## 2. Coverage matrix (processed / inputs in scope; `.` = category not claimed)\n")
    cats = sorted(scores["category_totals"])
    hdr = ["tool"] + [f"{c} ({scores['category_totals'][c]})" for c in cats]
    rows = []
    for tool, row in scores["coverage_matrix"].items():
        rows.append([tool] + [(f"{row[c]['processed']}/{row[c]['in_scope']}" if row[c]["claims"] else ".") for c in cats])
    A(md_table(hdr, rows))
    A("## 3. Per-category results (precision / recall / F1 at family, algorithm, parameter level)\n")
    for tool, t in scores["tools"].items():
        A(f"### {tool} {t['version']}\n")
        o = t["overall"]
        A(f"In scope {t['inputs_in_scope']} inputs; ran {t['inputs_run']}; processed {o['processed']} (coverage {f(o['coverage'], True)}); errors {o['errors']}, timeouts {o['timeouts']}, skipped {o['skipped']}.\n")
        rows = []
        for c, a in list(t["by_category"].items()) + [("**all claimed**", o)]:
            rows.append([c, a["processed"], f(a["coverage"], True)] + prf_cells(a["family"]) + prf_cells(a["algorithm"]) + prf_cells(a["parameters"]) +
                        [f(a["usage"]["accuracy"], True), f(a["param_accuracy"]["accuracy"], True), a["unmapped_findings"]])
        A(md_table(["category", "n", "cov", "fam P", "fam R", "fam F1", "alg P", "alg R", "alg F1", "par P", "par R", "par F1", "usage acc", "param acc", "unmapped"], rows))
        rows = [[ty, a["processed"]] + prf_cells(a["algorithm"]) + prf_cells(a["parameters"]) for ty, a in t["by_type"].items()]
        A("by input type\n\n" + md_table(["type", "n", "alg P", "alg R", "alg F1", "par P", "par R", "par F1"], rows))
        lib = o["library"]
        wk = o["weakness"]
        A(f"Library accuracy: name {f(lib['name_accuracy'], True)} version {f(lib['version_accuracy'], True)} (over {lib['expected']} expected). "
          f"Weakness P/R/F1: {' / '.join(prf_cells(wk))} (tp {wk['tp']}, fp {wk['fp']}, fn {wk['fn']}).\n")
    A("## 4. Hard cases (slices by build condition; algorithm-level)\n")
    tags = sorted({k for t in scores["tools"].values() for k in t["by_tag"]})
    rows = []
    for tool, t in scores["tools"].items():
        for tag in tags:
            a = t["by_tag"].get(tag)
            if a and a["processed"]:
                rows.append([tool, tag, a["processed"]] + prf_cells(a["algorithm"]) + [a["decoy_hits"]])
    A(md_table(["tool", "slice", "n", "alg P", "alg R", "alg F1", "decoy hits"], rows))
    A("## 5. Decoy hits (a reported `must_not_report` item or a config-disabled algorithm; penalty weight 2 each)\n")
    rows = [[tool, t["overall"]["decoy_hits"], t["overall"]["decoy_penalty"], t["by_tag"].get("decoy", {}).get("processed", 0), t["by_tag"].get("decoy", {}).get("decoy_hits", 0)] for tool, t in scores["tools"].items()]
    A(md_table(["tool", "decoy hits (all)", "penalty", "negative inputs processed", "hits on negative inputs"], rows))
    A("## 6. Runtime, memory, determinism\n")
    rows = []
    for tool, t in scores["tools"].items():
        o = t["overall"]
        rows.append([tool, o["runtime_median_s"], o["runtime_p95_s"], o["peak_rss_median_mb"], o["peak_rss_max_mb"], len(o["nondeterministic_inputs"])])
    A(md_table(["tool", "median s", "p95 s", "median RSS MB", "max RSS MB", "non-deterministic inputs"], rows))
    A("## 7. Public vs holdout (a large gap suggests tuning to the public set)\n")
    rows = []
    for tool, t in scores["tools"].items():
        for sp in ("public", "holdout"):
            a = t["by_split"].get(sp)
            if a:
                rows.append([tool, sp, a["processed"]] + prf_cells(a["family"]) + prf_cells(a["algorithm"]) + prf_cells(a["parameters"]))
    A(md_table(["tool", "split", "n", "fam P", "fam R", "fam F1", "alg P", "alg R", "alg F1", "par P", "par R", "par F1"], rows))
    return "\n".join(L)


def render_html(md: str, drill: List[Dict[str, Any]]) -> str:
    """Self-contained HTML: the markdown tables rendered as HTML tables plus per-input drill-down."""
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
    body.append("<h2>8. Per-input drill-down (inputs with any miss, false positive or decoy hit; capped)</h2>")
    for d in drill:
        body.append(f"<details><summary>{html.escape(d['tool'])} - {html.escape(d['input'])} (fp {d['fp']}, fn {d['fn']}, decoy {d['decoy']})</summary>"
                    f"<pre>expected: {html.escape(', '.join(d['expected']))}\nreported: {html.escape(', '.join(d['reported']))}\nmissed: {html.escape(', '.join(d['missed']))}\n"
                    f"false positives: {html.escape(', '.join(d['false_positives']))}\nunmapped: {html.escape(', '.join(d['unmapped']))}\ndecoys: {html.escape('; '.join(d['decoys']))}\n"
                    f"raw: {html.escape(d['raw'])}</pre></details>")
    css = ("body{font:14px system-ui,sans-serif;margin:2rem;max-width:1400px}table{border-collapse:collapse;margin:1rem 0;font-size:12px}"
           "td,th{border:1px solid #ccc;padding:2px 6px;text-align:right}th{background:#eee}td:first-child,th:first-child{text-align:left}pre{background:#f6f6f6;padding:8px;white-space:pre-wrap}")
    return f"<!doctype html><html><head><meta charset='utf-8'><title>crypto-bench report</title><style>{css}</style></head><body>{''.join(body)}</body></html>"
