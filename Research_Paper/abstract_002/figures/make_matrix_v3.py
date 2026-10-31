"""Fig. 1 (v3): benchmark answer key v3 (run_20261019_192116_release2-gtv3) and the Debian real-world corpus (DECISIONS D20/D23)."""
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

BENCH = Path(__file__).resolve().parents[3] / "crypto-bench"
rows = list(csv.DictReader(open(BENCH / "report/run_20261019_192116_release2-gtv3/gt-v3/scores.csv")))
rw = BENCH / "realworld"
vs = list(csv.DictReader(open(rw / "verify_sample.csv", encoding="utf-8")))
vk = json.loads((rw / "verify_key.json").read_text())
ver = defaultdict(Counter)
for r in vs:
    for t in vk[f"{r['package']}|{r['family']}"]:
        ver[t][r["verdict"]] += 1
PKG = {"cbom-scan": 155, "yara-findcrypt": 90, "signsrch": 92, "cbomkit-theia": 2}   # realworld/analysis.md


def val(tool, kind, sl, level, met):
    for r in rows:
        if r["tool"] == tool and r["slice_kind"] == kind and r["slice"] == sl and r["level"] == level:
            return None if r[met] in ("", "None") else float(r[met])
    return None


def ncats(tool):
    return sum(1 for r in rows if r["tool"] == tool and r["slice_kind"] == "category" and r["level"] == "algorithm"
               and r["recall"] not in ("", "None") and float(r["recall"]) > 0)


TOOLS = [("FindCrypt (YARA)", "yara-findcrypt"), ("signsrch", "signsrch"), ("CryptoAnalysis", "cryptoanalysis"),
         ("CBOMkit-theia", "cbomkit-theia"), ("Ours", "cbom-scan")]
COLS = ["Categories\nwith findings", "Native code\nrecall", "Native code\nprecision", "Parameter\nrecall",
        "Debian pkgs\nwith findings", "Unique claims\nconfirmed"]
cmap = LinearSegmentedColormap.from_list("blue", ["#e9f1fb", "#86b6ef", "#2a78d6", "#104281"])
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 6.4})
fig, ax = plt.subplots(figsize=(4.9, 1.95))
for i, (name, t) in enumerate(TOOLS):
    nc_r = val(t, "category", "native-constants", "algorithm", "recall")
    nc_p = val(t, "category", "native-constants", "algorithm", "precision")
    par = val(t, "overall", "all", "parameters", "recall")
    k = ncats(t)
    v = ver.get(t)
    cells = [(k / 16, f"{k} of 16"),
             (nc_r, None if nc_r is None else f"{nc_r:.2f}"),
             (nc_p, None if nc_p is None else f"{nc_p:.2f}"),
             (par, None if par is None else f"{par:.2f}"),
             (None if t not in PKG else PKG[t] / 205, None if t not in PKG else f"{PKG[t]}"),
             (None if not v else v["true"] / sum(v.values()), None if not v else f"{v['true']} of {sum(v.values())}")]
    for j, (x, txt) in enumerate(cells):
        if txt is None:
            ax.add_patch(plt.Rectangle((j + .04, i + .08), .92, .84, facecolor="#f4f4f2", edgecolor="#e4e3df", lw=.6))
            label = "not claimed" if j in (1, 2) else ("not run" if j == 4 else "not sampled")
            ax.text(j + .5, i + .5, label, ha="center", va="center", color="#9a9994", fontsize=5.8)
            continue
        ax.add_patch(plt.Rectangle((j + .04, i + .08), .92, .84, facecolor=cmap(x), edgecolor="white", lw=.6))
        ax.text(j + .5, i + .5, txt, ha="center", va="center", color="white" if x > .5 else "#1d1d1b",
                fontsize=6.6, fontweight="bold" if t == "cbom-scan" else "normal")
ax.axhline(4, color="#52514e", lw=.8)
ax.axvline(4, color="#52514e", lw=.6, ymin=0, ymax=1)
ax.set_xlim(0, 6); ax.set_ylim(len(TOOLS), 0)
ax.set_xticks([j + .5 for j in range(6)]); ax.set_xticklabels(COLS, fontsize=5.9); ax.xaxis.tick_top()
ax.set_yticks([i + .5 for i in range(len(TOOLS))]); ax.set_yticklabels([n for n, _ in TOOLS])
ax.tick_params(length=0)
for s in ax.spines.values():
    s.set_visible(False)
fig.savefig(Path(__file__).with_name("fig_matrix_v3.pdf"), bbox_inches="tight")
fig.savefig(Path(__file__).with_name("fig_matrix_v3.png"), bbox_inches="tight", dpi=220)
print("ok", dict(ver))
