"""Writes numbers.tex (macros) and tables/*.tex from the experiment outputs, so every number in the
paper comes from one place.  usage: python gen_tables.py"""
from __future__ import annotations

import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
DRAFT = HERE.parent
REPO = DRAFT.parents[1]
BENCH = REPO / "crypto-bench"
TAB = DRAFT / "tables"
TAB.mkdir(exist_ok=True)
sys.path.insert(0, str(BENCH))

V1 = json.loads((HERE / "main/scores_v1.json").read_text())
V2 = json.loads((HERE / "main/scores_v2.json").read_text())
SL = json.loads((HERE / "plots/slices.json").read_text())
CS = json.loads((HERE / "casestudy/case_study.json").read_text())
ABL_P = HERE / "ablation/ablation_scores.json"
ABL = json.loads(ABL_P.read_text()) if ABL_P.exists() else None
T1, T2 = V1["tools"], V2["tools"]

NAME = {"cbom-scan": r"\sys", "yara-findcrypt": "FindCrypt", "signsrch": "signsrch", "cbomkit-theia": "CBOMkit-theia",
        "cryptoanalysis": "CryptoAnalysis", "ssh-audit": "ssh-audit", "sslyze": "sslyze", "testssl.sh": "testssl.sh", "syft": "Syft"}
macros: dict[str, str] = {}


def f2(x):
    return "--" if x is None else f"{x:.2f}"


def pct(x):
    return "--" if x is None else f"{100 * x:.0f}\\%"


def m(name, val):
    macros[name] = val


def comma(n):
    return f"{n:,}".replace(",", "{,}")


# ------------------------------------------------------------------ dataset
from scorer.scoring import load_ground_truth  # noqa: E402
import os  # noqa: E402
os.environ["CB_GT_VERSION"] = "v1"
gts = load_ground_truth(BENCH, ("public", "holdout"))
TYPE_LABEL = {"small-app": "Native programs (C)", "native-elf": "Native libraries (ELF)", "native-pe": "Windows PE", "go": "Go", "rust": "Rust",
              "jvm": "JVM class / JAR", "android": "Android APK", "dotnet": ".NET assemblies", "python": "Python", "adversarial": "Adversarial",
              "negative": "Negative / decoy", "cert": "Certificates", "key": "Keys", "keystore": "Keystores", "config": "Configurations",
              "container": "Archives / images"}
rows = defaultdict(lambda: {"n": 0, "hold": 0, "find": 0, "algs": set()})
for g in gts.values():
    r = rows[g.type]
    r["n"] += 1
    r["hold"] += g.split == "holdout"
    r["find"] += len(g.findings)
    for f in g.findings:
        r["algs"].add(getattr(f, "algorithm", None) or getattr(f, "name", ""))
allalgs = set().union(*(r["algs"] for r in rows.values()))
tot_n, tot_f = sum(r["n"] for r in rows.values()), sum(r["find"] for r in rows.values())
m("nInputs", comma(tot_n)); m("nFindings", comma(tot_f)); m("nTypes", str(len(rows))); m("nAlgs", "286")  # distinct ground-truth algorithms, section 0 of the v1 report
m("nHoldout", comma(sum(r["hold"] for r in rows.values()))); m("nNeg", comma(sum(1 for g in gts.values() if g.negative)))
m("nCats", str(len(V1["category_totals"]))); m("nCommon", comma(SL["common_inputs"]))
lines = [r"\begin{table}[t]", r"\caption{Composition of \bench (answer key v1)}\label{tab:dataset}", r"\centering\small",
         r"\begin{tabular}{@{}lrrr@{}}", r"\toprule", r"Input type & Inputs & Holdout & Expected findings \\", r"\midrule"]
for t, r in sorted(rows.items(), key=lambda kv: -kv[1]["n"]):
    lines.append(f"{TYPE_LABEL.get(t, t)} & {comma(r['n'])} & {comma(r['hold'])} & {comma(r['find'])} \\\\")
lines += [r"\midrule", f"Total & {comma(tot_n)} & {comma(sum(r['hold'] for r in rows.values()))} & {comma(tot_f)} \\\\", r"\bottomrule",
          r"\end{tabular}", r"\end{table}"]
(TAB / "tab_dataset.tex").write_text("\n".join(lines))

# ------------------------------------------------------------------ main comparison
o = T1["cbom-scan"]["overall"]
for lv, k in (("family", "Fam"), ("algorithm", "Alg"), ("parameters", "Par")):
    m(f"o{k}P", f2(o[lv]["precision"])); m(f"o{k}R", f2(o[lv]["recall"])); m(f"o{k}F", f2(o[lv]["f1"]))
o2 = T2["cbom-scan"]["overall"]["algorithm"]
m("vtwoAlgP", f2(o2["precision"])); m("vtwoAlgR", f2(o2["recall"])); m("vtwoAlgF", f2(o2["f1"]))


def cat(tool, c, scores=T1):
    return scores.get(tool, {}).get("by_category", {}).get(c)


nc = {t: cat(t, "native-constants")["algorithm"] for t in ("cbom-scan", "yara-findcrypt", "signsrch")}
m("ncOursR", f2(nc["cbom-scan"]["recall"])); m("ncOursP", f2(nc["cbom-scan"]["precision"]))
m("ncYaraR", f2(nc["yara-findcrypt"]["recall"])); m("ncYaraP", f2(nc["yara-findcrypt"]["precision"]))
m("ncSigR", f2(nc["signsrch"]["recall"])); m("ncSigP", f2(nc["signsrch"]["precision"]))
best = max(("yara-findcrypt", "signsrch"), key=lambda t: nc[t]["recall"])
m("ncBestBaseR", f2(nc[best]["recall"])); m("ncBestBaseP", f2(nc[best]["precision"]))
m("jvmOursR", f2(cat("cbom-scan", "jvm-api")["algorithm"]["recall"])); m("jvmCaR", f2(cat("cryptoanalysis", "jvm-api")["algorithm"]["recall"]))

GROUPS = [("native-constants", ["cbom-scan", "yara-findcrypt", "signsrch"]), ("jvm-api", ["cbom-scan", "cryptoanalysis"]),
          ("certs", ["cbom-scan", "cbomkit-theia"]), ("ssh-keys", ["cbom-scan", "cbomkit-theia"]), ("keystore", ["cbom-scan", "cbomkit-theia"]),
          ("containers", ["cbom-scan", "cbomkit-theia"]), ("config-tls", ["cbom-scan", "cbomkit-theia", "sslyze", "testssl.sh"]),
          ("config-ssh", ["cbom-scan", "ssh-audit"])]
lines = [r"\begin{table*}[t]", r"\caption{Results where baselines compete (answer key v1). $n$ = inputs the tool processed in that category; "
         r"cov = processed / in scope. Each tool is scored only on categories it claims, so rows of different tools in one category can cover "
         r"different inputs (the live-server tools load only configurations their server accepts). Best algorithm-level $F_1$ per category in bold.}\label{tab:main}",
         r"\centering\small", r"\begin{tabular}{@{}llrrccccccc@{}}", r"\toprule",
         r" & & & & \multicolumn{3}{c}{Algorithm level} & \multicolumn{3}{c}{Parameter level} & Decoy \\",
         r"\cmidrule(lr){5-7}\cmidrule(lr){8-10}", r"Category & Tool & $n$ & cov & P & R & $F_1$ & P & R & $F_1$ & hits \\", r"\midrule"]
for c, tools in GROUPS:
    present = [(t, cat(t, c)) for t in tools if cat(t, c)]
    bestf = max((s["algorithm"]["f1"] or 0) for _, s in present)
    for i, (t, s) in enumerate(present):
        a, p = s["algorithm"], s["parameters"]
        fa = f2(a["f1"])
        if (a["f1"] or 0) == bestf and bestf > 0:
            fa = r"\textbf{" + fa + "}"
        lab = (r"\multirow{%d}{*}{%s}" % (len(present), c)) if i == 0 else ""
        lines.append(f"{lab} & {NAME[t]} & {comma(s['processed'])} & {pct(s['coverage'])} & {f2(a['precision'])} & {f2(a['recall'])} & {fa} & "
                     f"{f2(p['precision'])} & {f2(p['recall'])} & {f2(p['f1'])} & {s.get('decoy_hits', 0)} \\\\")
    lines.append(r"\midrule")
lines[-1] = r"\bottomrule"
lines += [r"\end{tabular}", r"\end{table*}"]
(TAB / "tab_main.tex").write_text("\n".join(lines))

# per-category appendix table
lines = [r"\begin{table*}[h]", r"\caption{\sys on every category (answer key v1; v2 algorithm-level $F_1$ beside it).}\label{tab:percat}", r"\centering\small",
         r"\begin{tabular}{@{}lrrccccccccc@{}}", r"\toprule",
         r" & & & \multicolumn{3}{c}{Family} & \multicolumn{3}{c}{Algorithm} & \multicolumn{2}{c}{Parameters} & v2 \\",
         r"\cmidrule(lr){4-6}\cmidrule(lr){7-9}\cmidrule(lr){10-11}", r"Category & $n$ & cov & P & R & $F_1$ & P & R & $F_1$ & R & $F_1$ & alg $F_1$ \\", r"\midrule"]
for c, s in sorted(T1["cbom-scan"]["by_category"].items()):
    fa, a, p = s["family"], s["algorithm"], s["parameters"]
    v2f = cat("cbom-scan", c, T2)["algorithm"]["f1"]
    lines.append(f"{c} & {comma(s['processed'])} & {pct(s['coverage'])} & {f2(fa['precision'])} & {f2(fa['recall'])} & {f2(fa['f1'])} & "
                 f"{f2(a['precision'])} & {f2(a['recall'])} & {f2(a['f1'])} & {f2(p['recall'])} & {f2(p['f1'])} & {f2(v2f)} \\\\")
fa, a, p = o["family"], o["algorithm"], o["parameters"]
lines += [r"\midrule", f"all claimed & {comma(o['processed'])} & {pct(o['coverage'])} & {f2(fa['precision'])} & {f2(fa['recall'])} & {f2(fa['f1'])} & "
          f"{f2(a['precision'])} & {f2(a['recall'])} & {f2(a['f1'])} & {f2(p['recall'])} & {f2(p['f1'])} & {f2(o2['f1'])} \\\\",
          r"\bottomrule", r"\end{tabular}", r"\end{table*}"]
(TAB / "tab_percat.tex").write_text("\n".join(lines))

# ------------------------------------------------------------------ robustness slice macros
sl = {s["slice"]: s for s in SL["slices"]}
m("slUnstrR", f2(sl["unstripped"]["cbom-scan"]["R"])); m("slStrR", f2(sl["stripped"]["cbom-scan"]["R"]))
m("slUnstrP", f2(sl["unstripped"]["cbom-scan"]["P"])); m("slStrP", f2(sl["stripped"]["cbom-scan"]["P"]))
m("slStaticP", f2(sl["static link"]["cbom-scan"]["P"])); m("slCustomR", f2(sl["custom impl."]["cbom-scan"]["R"]))

# ------------------------------------------------------------------ public vs holdout
lines = [r"\begin{table}[t]", r"\caption{Public versus holdout split, algorithm level (v1). The holdout was read during diagnosis and is no longer blind.}\label{tab:split}",
         r"\centering\small", r"\begin{tabular}{@{}lcccccc@{}}", r"\toprule", r" & \multicolumn{3}{c}{Public} & \multicolumn{3}{c}{Holdout} \\",
         r"\cmidrule(lr){2-4}\cmidrule(lr){5-7}", r"Tool & P & R & $F_1$ & P & R & $F_1$ \\", r"\midrule"]
for t in ("cbom-scan", "yara-findcrypt", "signsrch", "cryptoanalysis", "cbomkit-theia"):
    sp = T1[t]["by_split"]
    pu, ho = sp["public"]["algorithm"], sp["holdout"]["algorithm"]
    lines.append(f"{NAME[t]} & {f2(pu['precision'])} & {f2(pu['recall'])} & {f2(pu['f1'])} & {f2(ho['precision'])} & {f2(ho['recall'])} & {f2(ho['f1'])} \\\\")
lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
(TAB / "tab_split.tex").write_text("\n".join(lines))

# ------------------------------------------------------------------ case study
SHORT = {"Git for Windows libcrypto (OpenSSL 3.2.2)": r"Git for Windows \texttt{libcrypto} (OpenSSL 3.2.2)",
         "Node.js node.exe (static OpenSSL 3.0.15)": r"Node.js \texttt{node.exe} (static OpenSSL 3.0.15)",
         "Git for Windows ssh.exe (OpenSSH 9.8p1)": r"Git for Windows \texttt{ssh.exe} (OpenSSH 9.8p1)",
         "Windows OpenSSH ssh.exe (9.5p2, LibreSSL)": r"Windows \texttt{ssh.exe} (OpenSSH 9.5p2, LibreSSL)",
         "PuTTY putty.exe": r"PuTTY 0.83 \texttt{putty.exe}", "Docker CLI docker.exe (Go)": r"Docker 28.4 \texttt{docker.exe} (Go 1.24)"}
lines = [r"\begin{table*}[t]", r"\caption{Vendor binaries outside the benchmark. Recall at algorithm level against the vendor's own listing "
         r"(hits / listed algorithms the vocabulary resolves). For the last two rows no listing exists; the number of algorithms reported is shown. "
         r"skip = input above the tool's size limit.}\label{tab:case}", r"\centering\footnotesize", r"\setlength{\tabcolsep}{3pt}",
         r"\begin{tabular}{@{}lrccc@{}}", r"\toprule", r"Binary & MB & \sys & FindCrypt & signsrch \\", r"\midrule"]
ours_r, base_r = [], []
for r in CS:
    cells = []
    for t in ("cbom-scan", "yara-findcrypt", "signsrch"):
        x = r["tools"].get(t, {})
        if x.get("status") != "ok":
            cells.append("skip" if x.get("status") == "error" else "--")
        elif "alg_recall" in x:
            n = len(r["listed_algorithms"])
            cells.append(f"{x['alg_recall']:.2f} ({x['alg_hit']}/{n})")
            (ours_r if t == "cbom-scan" else base_r).append(x["alg_recall"])
        else:
            cells.append(f"{x['reported_algorithms']} reported")
    lines.append(f"{SHORT[r['case']]} & {r['size'] / 1e6:.1f} & " + " & ".join(cells) + r" \\")
lines += [r"\bottomrule", r"\end{tabular}", r"\end{table*}"]
(TAB / "tab_case.tex").write_text("\n".join(lines))
m("csMinR", f2(min(ours_r))); m("csMaxR", f2(max(ours_r))); m("csBaseMaxR", f2(max(base_r)))
for r in CS:     # the ML-KEM statements in the text must hold
    if "algorithms" in r["tools"].get("yara-findcrypt", {}):
        assert not any("ML-KEM" in a for t in ("yara-findcrypt", "signsrch") for a in r["tools"][t].get("algorithms", []))

# ------------------------------------------------------------------ runtime
lines = [r"\begin{table}[t]", r"\caption{Runtime, memory and failures per tool over its in-scope inputs (v1 run, six workers).}\label{tab:runtime}",
         r"\centering\footnotesize", r"\setlength{\tabcolsep}{3.5pt}", r"\begin{tabular}{@{}lrrrrrr@{}}", r"\toprule",
         r"Tool & \multicolumn{2}{c}{Time (s)} & \multicolumn{2}{c}{RSS (MB)} & Err. & T/O \\", r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}",
         r" & p50 & p95 & p50 & max & & \\", r"\midrule"]
for t in ("cbom-scan", "yara-findcrypt", "signsrch", "cbomkit-theia", "cryptoanalysis", "ssh-audit", "sslyze", "testssl.sh", "syft"):
    s = T1[t]["overall"]
    lines.append(f"{NAME[t]} & {s['runtime_median_s']:.2f} & {s['runtime_p95_s']:.2f} & {s['peak_rss_median_mb']:.0f} & {s['peak_rss_max_mb']:.0f} & "
                 f"{s['errors']} & {s['timeouts']} \\\\")
lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
(TAB / "tab_runtime.tex").write_text("\n".join(lines))
m("rtOursMed", f"{T1['cbom-scan']['overall']['runtime_median_s']:.1f}")
rt = [r for r in json.loads((HERE / "plots/runtime.json").read_text()) if r["tool"] == "cbom-scan" and r["dur"]]
m("rtOursCPUh", f"{sum(r['dur'] for r in rt) / 3600:.1f}")

# ------------------------------------------------------------------ error buckets (from the benchmark's own report for v1; cbom-scan rows)
md = (BENCH / "report/run_20261019_114536_all-but-capa/summary.md").read_text(encoding="utf-8")
sec = md.split("### cbom-scan", 2)[2] if md.count("### cbom-scan") > 1 else md.split("### cbom-scan")[1]
blk = sec.split("algorithm-level totals by root-cause bucket")[1].split("###")[0]
bucket = [l.strip("|").split("|") for l in blk.splitlines() if l.startswith("| ") and not l.startswith("| bucket")]
fpsec = sec.split("top false positives")[1].split("most frequent unmapped")[0]
lines = [r"\begin{table}[t]", r"\caption{Algorithm-level errors of \sys by most specific hard-case tag of the input (v1).}\label{tab:errors}",
         r"\centering\footnotesize", r"\begin{tabular}{@{}lrrrr@{}}", r"\toprule", r"Bucket & TP & FP & FN & FP share \\", r"\midrule"]
tot_fp = sum(int(b[2]) for b in bucket)
for b in bucket[:10]:
    name, tp, fp, fn = b[0].strip(), int(b[1]), int(b[2]), int(b[3])
    lines.append(f"{name} & {comma(tp)} & {comma(fp)} & {comma(fn)} & {100 * fp / tot_fp:.0f}\\% \\\\")
lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
(TAB / "tab_errors.tex").write_text("\n".join(lines))
m("errStaticShare", f"{100 * (int(next(b for b in bucket if b[0].strip() == 'static-link')[2]) + int(next(b for b in bucket if b[0].strip() == 'stripped')[2])) / tot_fp:.0f}")

# ------------------------------------------------------------------ ablation
CFG_LABEL = [("full", "Full system"), ("minus-names", "$-$ names"), ("minus-tables", "$-$ constant tables"), ("minus-instr", "$-$ instruction constants"),
             ("minus-managed", "$-$ managed bytecode"), ("minus-artefact", "$-$ artefacts \\& config"), ("minus-library", "$-$ library composition"),
             ("no-constraint", "$-$ capability constraint"), ("only-names", "names only"), ("only-tables", "constant tables only"), ("only-instr", "instruction constants only")]
if ABL:
    full = ABL["full"]["overall"]["algorithm"]
    cols = [("native-constants", "by_category"), ("native-symbols", "by_category"), ("jvm-api", "by_category"), ("certs", "by_category"), ("stripped", "by_tag")]
    lines = [r"\begin{table*}[t]", r"\caption{Lane ablation (answer key v1, all \nInputs{} inputs). Each configuration re-runs the unmodified correlator on captured evidence "
             r"with lanes removed. $\Delta$ is the change in overall algorithm-level recall against the full system; the right block gives algorithm-level recall per slice.}\label{tab:ablation}",
             r"\centering\small", r"\begin{tabular}{@{}lccccccccc@{}}", r"\toprule",
             r" & \multicolumn{4}{c}{Overall, algorithm level} & \multicolumn{5}{c}{Recall by slice} \\", r"\cmidrule(lr){2-5}\cmidrule(lr){6-10}",
             r"Configuration & P & R & $F_1$ & $\Delta$R & native-const. & native-sym. & JVM API & certs & stripped \\", r"\midrule"]
    drops = {}
    for k, lab in CFG_LABEL:
        if k not in ABL:
            continue
        s = ABL[k]
        a = s["overall"]["algorithm"]
        d = (a["recall"] or 0) - (full["recall"] or 0)
        drops[k] = d
        vals = [f2((s[w].get(c) or {}).get("algorithm", {}).get("recall")) for c, w in cols]
        if k == "only-names":
            lines.append(r"\midrule")
        lines.append(f"{lab} & {f2(a['precision'])} & {f2(a['recall'])} & {f2(a['f1'])} & {'--' if k == 'full' else f'{d:+.2f}'} & " + " & ".join(vals) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table*}"]
    (TAB / "tab_ablation.tex").write_text("\n".join(lines))
    best_single = max(("only-names", "only-tables", "only-instr"), key=lambda k: ABL[k]["overall"]["algorithm"]["recall"] or 0)
    m("ablFullR", f2(full["recall"])); m("ablBestSingleR", f2(ABL[best_single]["overall"]["algorithm"]["recall"]))
    m("ablWorstDropR", f"{-(ABL[best_single]['overall']['algorithm']['recall'] - full['recall']):.2f}")

    def g(cfg, where, key, lv="algorithm", met="recall"):
        return f2(((ABL[cfg][where].get(key) or {}).get(lv) or {}).get(met))
    m("ablMinusNamesR", f2(ABL["minus-names"]["overall"]["algorithm"]["recall"])); m("ablMinusNamesP", f2(ABL["minus-names"]["overall"]["algorithm"]["precision"]))
    m("ablFullP", f2(full["precision"]))
    m("ablFullStrR", g("full", "by_tag", "stripped")); m("ablNamesOnlyStrR", g("only-names", "by_tag", "stripped"))
    m("ablMinusTablesStrR", g("minus-tables", "by_tag", "stripped")); m("ablMinusNamesStrR", g("minus-names", "by_tag", "stripped"))
    m("ablTablesOnlyNcR", g("only-tables", "by_category", "native-constants")); m("ablTablesOnlyP", f2(ABL["only-tables"]["overall"]["algorithm"]["precision"]))
    m("ablMinusTablesR", f2(ABL["minus-tables"]["overall"]["algorithm"]["recall"]))
    m("ablMinusManagedJvmR", g("minus-managed", "by_category", "jvm-api")); m("ablMinusArtefactCertR", g("minus-artefact", "by_category", "certs"))
    m("ablFullJvmR", g("full", "by_category", "jvm-api")); m("ablFullCertR", g("full", "by_category", "certs"))
    m("ablInstrOnlyR", f2(ABL["only-instr"]["overall"]["algorithm"]["recall"]))
    json.dump({k: {"P": ABL[k]["overall"]["algorithm"]["precision"], "R": ABL[k]["overall"]["algorithm"]["recall"],
                   "F1": ABL[k]["overall"]["algorithm"]["f1"], "dR": drops.get(k)} for k in ABL}, sys.stdout, indent=1)
else:
    (TAB / "tab_ablation.tex").write_text(r"\begin{table}[t]\caption{Ablation pending}\label{tab:ablation}\end{table}")
    m("ablWorstDropR", "??"); m("ablFullR", "??"); m("ablBestSingleR", "??")

# ------------------------------------------------------------------ related-work capability table (static)
C, P, X = r"\cmark", r"\pmark", r"\xmark"
REL = [("signsrch, FindCrypt~\\cite{signsrch,findcrypt}", X, C, X, X, X, X, X, X),
       ("capa~\\cite{capa}", C, P, C, X, X, X, P, X),
       ("Aligot, CryptoHunt~\\cite{calvet2012,xu2017cryptohunt}", X, X, X, X, X, X, C, X),
       ("Where's Crypto?~\\cite{meijer2021}", X, X, X, X, X, X, C, X),
       ("BinCrypto~\\cite{hu2025bincrypto}", X, X, X, X, X, X, C, X),
       ("CryptoGuard, CryptoAnalysis~\\cite{rahaman2019cryptoguard,cryptoanalysis}", X, X, X, C, X, X, X, X),
       ("CBOMkit-theia~\\cite{cbomkit}", X, X, X, X, C, X, X, C),
       ("Syft, OSSPolice~\\cite{syft,duan2017osspolice}", X, X, X, X, X, C, X, X),
       ("\\sys (this work)", C, C, C, C, C, C, X, C)]
lines = [r"\begin{table*}[t]", r"\caption{Capabilities of related approaches. \cmark{} supported; \pmark{} partial; \xmark{} not supported. "
         r"``CBOM output'' means a whole-artefact inventory in a standard CBOM format.}\label{tab:related}",
         r"\centering\small", r"\resizebox{\textwidth}{!}{%", r"\begin{tabular}{@{}lcccccccc@{}}", r"\toprule",
         r"Approach & Names & Tables & Instr.\ consts & Managed & Certs / configs & Library ID & Function semantics & CBOM output \\", r"\midrule"]
for row in REL:
    lines.append(" & ".join(row) + r" \\")
lines += [r"\bottomrule", r"\end{tabular}}", r"\end{table*}"]
(TAB / "tab_related.tex").write_text("\n".join(lines))

(DRAFT / "numbers.tex").write_text("% generated by experiments/gen_tables.py; do not edit\n" +
                                   "\n".join(f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in sorted(macros.items())) + "\n")
print("\nmacros:", macros)
