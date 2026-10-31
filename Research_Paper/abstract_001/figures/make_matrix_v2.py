"""Fig. 1 of the extended abstract: who finds what. Values come from the full paper's score files (answer key v1)."""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

EXP = Path(__file__).resolve().parents[2] / "draft_001" / "experiments"
v = json.loads((EXP / "main/scores_v1.json").read_text())["tools"]
a = json.loads((EXP / "ablation/ablation_scores.json").read_text())
cs = json.loads((EXP / "casestudy/case_study.json").read_text())

def cat(src, cat_, met="recall"):
    x = src.get("by_category", {}).get(cat_)
    return None if not x else x["algorithm"][met]

def vend(tool):
    r = [c["tools"][tool]["alg_recall"] for c in cs if c["tools"].get(tool, {}).get("alg_recall") is not None]
    return (min(r), max(r)) if r else None

COLS = ["Categories\nwith findings", "Native code\nrecall", "Native code\nprecision", "Parameter\nrecall", "Vendor binaries\nrecall"]
ROWS = [("FindCrypt (YARA)", v["yara-findcrypt"], vend("yara-findcrypt")),
        ("signsrch", v["signsrch"], vend("signsrch")),
        ("CryptoAnalysis", v["cryptoanalysis"], None),
        ("CBOMkit-theia", v["cbomkit-theia"], None),
        ("Ours, constant tables only", a["only-tables"], None),
        ("Ours, names only", a["only-names"], None),
        ("Ours, all six lanes fused", v["cbom-scan"], vend("cbom-scan"))]
cmap = LinearSegmentedColormap.from_list("blue", ["#e9f1fb", "#86b6ef", "#2a78d6", "#104281"])
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 6.6})
fig, ax = plt.subplots(figsize=(4.8, 2.45))
for i, (name, src, vb) in enumerate(ROWS):
    ncov = sum(1 for x in src["by_category"].values() if (x["algorithm"]["recall"] or 0) > 0)
    vals = [ncov, cat(src, "native-constants"), cat(src, "native-constants", "precision"), src["overall"]["parameters"]["recall"]]
    for j in range(5):
        if j == 0:
            x = vals[0] / 16; txt = f"{vals[0]} of 16"
        elif j < 4:
            x = vals[j]; txt = None if x is None else f"{x:.2f}"
        else:
            x = None if vb is None else (vb[0] + vb[1]) / 2; txt = None if vb is None else f"{vb[0]:.2f}–{vb[1]:.2f}"
        if txt is None or (x == 0 and j in (2, 3) and "Ours," in name and "fused" not in name):
            if txt is None:
                ax.add_patch(plt.Rectangle((j + .04, i + .08), .92, .84, facecolor="#f4f4f2", edgecolor="#e4e3df", lw=.6))
                ax.text(j + .5, i + .5, "not claimed" if "Ours" not in name else "n/a", ha="center", va="center", color="#9a9994", fontsize=6.3)
                continue
        ax.add_patch(plt.Rectangle((j + .04, i + .08), .92, .84, facecolor=cmap(x), edgecolor="white", lw=.6))
        ax.text(j + .5, i + .5, txt, ha="center", va="center", color="white" if x > .5 else "#1d1d1b",
                fontsize=7, fontweight="bold" if "fused" in name else "normal")
ax.axhline(4, color="#52514e", lw=.8)
ax.set_xlim(0, 5); ax.set_ylim(len(ROWS), 0)
ax.set_xticks([j + .5 for j in range(5)]); ax.set_xticklabels(COLS, fontsize=6.2); ax.xaxis.tick_top()
ax.set_yticks([i + .5 for i in range(len(ROWS))]); ax.set_yticklabels([r[0] for r in ROWS])
ax.tick_params(length=0)
for s in ax.spines.values(): s.set_visible(False)
fig.savefig(Path(__file__).with_name("fig_matrix_v2.pdf"), bbox_inches="tight")
fig.savefig(Path(__file__).with_name("fig_matrix_v2.png"), bbox_inches="tight", dpi=220)
print("ok")
