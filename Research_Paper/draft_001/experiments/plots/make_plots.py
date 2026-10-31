"""Figures F5 (robustness by build condition) and F6 (runtime/memory vs input size).
Palette: first three validated categorical slots (all-pairs safe); marker shape is the secondary
encoding so the figures read in grayscale."""
import json
import math
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
FIG = HERE.parents[1] / "figures"
FIG.mkdir(exist_ok=True)
TOOLS = [("cbom-scan", "Ours", "#2a78d6", "o"), ("yara-findcrypt", "FindCrypt (YARA)", "#eb6834", "s"), ("signsrch", "signsrch", "#1baf7a", "^")]
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral", "Times New Roman", "DejaVu Serif"], "mathtext.fontset": "stix",
                     "font.size": 7.5, "axes.edgecolor": MUTED, "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": INK,
                     "axes.linewidth": 0.6, "xtick.major.width": 0.6, "ytick.major.width": 0, "pdf.fonttype": 42})

# ---------- F5 robustness ----------
d = json.loads((HERE / "slices.json").read_text())
slices = [s for s in d["slices"] if s["slice"] != "dynamic link"]       # only decoys in the shared scope; see caption
groups = [("Symbols", ["unstripped", "stripped"]), ("Linking", ["static link"]), ("Optimisation", ["-O0", "-O2", "-O3", "-Os"]),
          ("Compiler", ["gcc", "clang"]), ("Architecture", ["x86-64", "AArch64", "ARMv7", "i386"]),
          ("Build options", ["LTO", "HW crypto off"]), ("Adversarial", ["custom impl.", "XOR-encoded"]), ("Language", ["Go", "Rust"])]
order, ypos, seps, y = [], [], [], 0.0
lookup = {s["slice"]: s for s in slices}
for gi, (g, names) in enumerate(groups):
    for nm in names:
        order.append(lookup[nm]); ypos.append(y); y += 1
    seps.append(y - 0.5 + 0.25)
    y += 0.5
fig, axes = plt.subplots(1, 2, figsize=(7.0, 3.6), sharey=True, gridspec_kw={"wspace": 0.12})
for ax, metric, title in ((axes[0], "R", "Algorithm-level recall"), (axes[1], "P", "Algorithm-level precision")):
    for k, (tool, label, col, mk) in enumerate(TOOLS):
        xs = [s[tool][metric] for s in order]
        ys = [yy + (k - 1) * 0.22 for yy in ypos]
        ax.scatter([x if x is not None else math.nan for x in xs], ys, s=16, marker=mk, color=col, edgecolors="white", linewidths=0.6, zorder=3, label=label)
    ax.set_xlim(0, 1.0)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0]); ax.set_xticklabels(["0", ".25", ".50", ".75", "1"])
    ax.grid(axis="x", color=GRID, linewidth=0.6, zorder=0)
    for sp in ("top", "right", "left"):
        ax.spines[sp].set_visible(False)
    for s_ in seps[:-1]:
        ax.axhline(s_, color=GRID, linewidth=0.6, zorder=0)
    ax.set_title(title, fontsize=8, color=INK, loc="left")
axes[0].set_yticks(ypos)
axes[0].set_yticklabels([f'{s["slice"]}  (n={s["n"]})' for s in order])
axes[0].invert_yaxis()
gy = 0.0
for g, names in groups:
    mid = gy + (len(names) - 1) / 2
    axes[0].text(-0.47, mid, g, transform=axes[0].get_yaxis_transform(), ha="right", va="center", fontsize=7, color=MUTED, style="italic")
    gy += len(names) + 0.5
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.55, 1.02), handletextpad=0.3, columnspacing=1.6)
fig.savefig(FIG / "fig_robustness.pdf", bbox_inches="tight")
fig.savefig(FIG / "fig_robustness.png", bbox_inches="tight", dpi=200)

# ---------- F6 runtime / memory vs size ----------
rt = [r for r in json.loads((HERE / "runtime.json").read_text()) if r["status"] == "ok" and r["size"] and r["dur"]]
edges = [10 ** (e / 2) for e in range(6, 19)]         # 1 kB .. 1 GB, half-decade bins
fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.3), gridspec_kw={"wspace": 0.28})
summary = {}
for tool, label, col, mk in TOOLS:
    pts = [r for r in rt if r["tool"] == tool]
    for ax, key, scale in ((axes[0], "dur", 1.0), (axes[1], "rss_kb", 1 / 1024)):
        xs, med, lo, hi = [], [], [], []
        for a, b in zip(edges, edges[1:]):
            v = sorted(r[key] * scale for r in pts if a <= r["size"] < b and r[key])
            if len(v) >= 5:
                xs.append(math.sqrt(a * b)); med.append(statistics.median(v)); lo.append(v[int(0.1 * (len(v) - 1))]); hi.append(v[int(0.9 * (len(v) - 1))])
        ax.fill_between(xs, lo, hi, color=col, alpha=0.12, linewidth=0)
        ax.plot(xs, med, color=col, linewidth=1.6, marker=mk, markersize=4, markeredgecolor="white", markeredgewidth=0.6, label=label)
        summary.setdefault(tool, {})[key] = list(zip(xs, med))
for ax, lab in ((axes[0], "Wall-clock time per input (s)"), (axes[1], "Peak resident memory (MB)")):
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("Input size (bytes)"); ax.set_ylabel(lab)
    ax.grid(color=GRID, linewidth=0.6, which="major"); ax.set_axisbelow(True)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    ax.tick_params(axis="y", width=0.6, color=MUTED)
axes[0].legend(frameon=False, loc="upper left")
fig.savefig(FIG / "fig_scalability.pdf", bbox_inches="tight")
fig.savefig(FIG / "fig_scalability.png", bbox_inches="tight", dpi=200)
(HERE / "scalability_summary.json").write_text(json.dumps(summary, indent=1))
print("ok")
