"""Fig. 1 (v4). (a) what an inventory sees for three OpenSSL 3.3.2 programs, measured (x86-64 gcc -O2 benchmark inputs);
(b) benchmark answer key v3 (run_20261019_192116_release2-gtv3) and Debian corpus (DECISIONS D20/D23)."""
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import FancyBboxPatch

BENCH = Path(__file__).resolve().parents[3] / "crypto-bench"
rows = list(csv.DictReader(open(BENCH / "report/run_20261019_192116_release2-gtv3/gt-v3/scores.csv")))
rw = BENCH / "realworld"
ver = defaultdict(Counter)
vk = json.loads((rw / "verify_key.json").read_text())
for r in csv.DictReader(open(rw / "verify_sample.csv", encoding="utf-8")):
    for t in vk[f"{r['package']}|{r['family']}"]:
        ver[t][r["verdict"]] += 1
DEB = {"cbom-scan": (155, 95), "signsrch": (92, 43), "yara-findcrypt": (90, 12), "cbomkit-theia": (2, 4)}   # realworld/analysis.md

INK, MUTED, GRID = "#1d1d1b", "#52514e", "#e4e3df"
BLUE, BLUE_T, ORANGE, ORANGE_T = "#2a78d6", "#e9f1fb", "#eb6834", "#fdeee7"
cmap = LinearSegmentedColormap.from_list("blue", ["#e9f1fb", "#86b6ef", "#2a78d6", "#104281"])
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 6.4})


def val(tool, kind, sl, level, met):
    for r in rows:
        if r["tool"] == tool and r["slice_kind"] == kind and r["slice"] == sl and r["level"] == level:
            return None if r[met] in ("", "None") else float(r[met])
    return None


def ncats(tool):
    return sum(1 for r in rows if r["tool"] == tool and r["slice_kind"] == "category" and r["level"] == "algorithm"
               and r["recall"] not in ("", "None") and float(r["recall"]) > 0)


fig = plt.figure(figsize=(4.95, 3.55))
# ---------------------------------------------------------------- (a)
axa = fig.add_axes([0.0, 0.60, 1.0, 0.40])
axa.set_xlim(0, 10); axa.set_ylim(0, 4.2); axa.axis("off")
axa.text(0.0, 3.95, "(a)  What an inventory sees: three programs, same library (OpenSSL 3.3.2)", fontsize=7, fontweight="bold", color=INK, va="center")
progs = [("Signs with ECDSA\non P-521", "ECDSA", "curve?"), ("Agrees a key with DH\nover ffdhe3072", "DH", "group?"), ("Encrypts with\nAES-128-CBC", "AES", "key size, mode?")]
xs = [2.55, 5.05, 7.55]
for (lab, alg, miss), x in zip(progs, xs):
    axa.text(x + 1.05, 3.35, lab, ha="center", va="center", fontsize=6.2, color=INK)
axa.text(0.0, 2.25, "Dynamically\nlinked", fontsize=6.4, color=INK, va="center", fontweight="bold")
axa.text(0.0, 0.75, "Statically\nlinked", fontsize=6.4, color=INK, va="center", fontweight="bold")
for (lab, alg, miss), x in zip(progs, xs):
    axa.add_patch(FancyBboxPatch((x, 1.75), 2.1, 1.0, boxstyle="round,pad=0,rounding_size=0.12", fc=BLUE_T, ec=BLUE, lw=0.9))
    axa.text(x + 1.05, 2.42, f"1 import: {alg}", ha="center", va="center", fontsize=6.4, color=INK, fontweight="bold")
    axa.text(x + 1.05, 2.02, f"{miss}", ha="center", va="center", fontsize=6.0, color=MUTED, style="italic")
axa.add_patch(FancyBboxPatch((xs[0], 0.25), xs[2] + 2.1 - xs[0], 1.0, boxstyle="round,pad=0,rounding_size=0.12", fc=ORANGE_T, ec=ORANGE, lw=0.9))
axa.text((xs[0] + xs[2] + 2.1) / 2, 0.92, "Identical inventory for all three programs",
         ha="center", va="center", fontsize=6.4, color=INK, fontweight="bold")
axa.text((xs[0] + xs[2] + 2.1) / 2, 0.52, "82 items stripped, 160 with symbols: the same 177 library items, called or not",
         ha="center", va="center", fontsize=6.0, color=MUTED, style="italic")

# ---------------------------------------------------------------- (b)
axb = fig.add_axes([0.0, 0.0, 1.0, 0.56])
TOOLS = [("FindCrypt (YARA)", "yara-findcrypt"), ("signsrch", "signsrch"), ("CryptoAnalysis", "cryptoanalysis"),
         ("CBOMkit-theia", "cbomkit-theia"), ("Ours", "cbom-scan")]
COLS = ["Categories\ncovered", "Native\nrecall", "Native\nprecision", "Parameter\nrecall", "Packages\nwith crypto", "Algorithm\nfamilies", "Unique claims\nconfirmed"]
X0 = 2.25
axb.set_xlim(0, X0 + len(COLS)); axb.set_ylim(len(TOOLS) + 1.55, 0); axb.axis("off")
axb.text(0, 0.05, "(b)  Benchmark (answer key v3) and 205 Debian packages", fontsize=7, fontweight="bold", color=INK, va="center")
axb.text(X0 + 2.0, 0.55, "Benchmark: 6,062 artefacts", ha="center", va="center", fontsize=6.2, color=MUTED)
axb.text(X0 + 5.5, 0.55, "Debian 13: 205 packages", ha="center", va="center", fontsize=6.2, color=MUTED)
axb.plot([X0 + .1, X0 + 3.9], [0.72, 0.72], color=GRID, lw=0.8); axb.plot([X0 + 4.1, X0 + 6.9], [0.72, 0.72], color=GRID, lw=0.8)
for j, c in enumerate(COLS):
    axb.text(X0 + j + .5, 1.1, c, ha="center", va="center", fontsize=5.8, color=INK)
Y0 = 1.55
for i, (name, t) in enumerate(TOOLS):
    y = Y0 + i
    axb.text(X0 - .12, y + .5, name, ha="right", va="center", fontsize=6.3, color=INK, fontweight="bold" if t == "cbom-scan" else "normal")
    k = ncats(t)
    nc_r = val(t, "category", "native-constants", "algorithm", "recall")
    nc_p = val(t, "category", "native-constants", "algorithm", "precision")
    par = val(t, "overall", "all", "parameters", "recall")
    deb = DEB.get(t)
    v = ver.get(t)
    cells = [(k / 16, f"{k}/16"),
             (nc_r, None if nc_r is None else f"{nc_r:.2f}"),
             (nc_p, None if nc_p is None else f"{nc_p:.2f}"),
             (par, None if par is None else f"{par:.2f}"),
             (None if not deb else deb[0] / 205, None if not deb else str(deb[0])),
             (None if not deb else deb[1] / 95, None if not deb else str(deb[1])),
             (None if not v else v["true"] / sum(v.values()), None if not v else f"{v['true']}/{sum(v.values())}")]
    for j, (x, txt) in enumerate(cells):
        xx = X0 + j + (0.08 if j >= 4 else 0)
        if txt is None:
            axb.add_patch(plt.Rectangle((xx + .05, y + .08), .88, .84, facecolor="#f4f4f2", edgecolor="none"))
            axb.text(xx + .49, y + .5, "–", ha="center", va="center", color="#9a9994", fontsize=7)
            continue
        axb.add_patch(plt.Rectangle((xx + .05, y + .08), .88, .84, facecolor=cmap(min(x, 1)), edgecolor="none"))
        axb.text(xx + .49, y + .5, txt, ha="center", va="center", color="white" if x > .5 else INK,
                 fontsize=6.5, fontweight="bold" if t == "cbom-scan" else "normal")
axb.plot([X0 - 1.9, X0 + 7.08], [Y0 + 4, Y0 + 4], color=MUTED, lw=0.8)
fig.savefig(Path(__file__).with_name("fig_v4.pdf"), bbox_inches="tight")
fig.savefig(Path(__file__).with_name("fig_v4.png"), bbox_inches="tight", dpi=220)
print("ok")
