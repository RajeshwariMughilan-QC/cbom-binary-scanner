"""Fig. 1 (v6): algorithm-level recall per tool and input category, answer key v3 (run_20261019_192116_release2-gtv3).
Layout follows the benchmark's coverage matrix, but each cell holds recall, not processed/in-scope.  '·' = category not claimed.
Syft is omitted: it identifies libraries, not algorithms, so it has no algorithm-level recall."""
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

BENCH = Path(__file__).resolve().parents[3] / "crypto-bench"
rows = list(csv.DictReader(open(BENCH / "report/run_20261019_192116_release2-gtv3/gt-v3/scores.csv")))
R = {}
for r in rows:
    if r["slice_kind"] == "category" and r["level"] == "algorithm":
        R[(r["tool"], r["slice"])] = None if r["recall"] in ("", "None") else float(r["recall"])
N = {(r["tool"], r["slice"]): int(r["processed"]) for r in rows if r["slice_kind"] == "category" and r["level"] == "algorithm"}

GROUPS = [("Native code", [("native-constants", "constants"), ("native-symbols", "symbols"), ("native-api", "API calls"),
                           ("native-library-content", "library content"), ("library-version", "library version"),
                           ("android-native", "Android native")]),
          ("Managed code", [("jvm-api", "Java"), ("android-api", "Android"), ("dotnet-api", ".NET"), ("python-api", "Python")]),
          ("Keys, certs, configs", [("certs", "certificates"), ("keystore", "keystores"), ("ssh-keys", "SSH keys"),
                                                ("config-tls", "TLS config"), ("config-ssh", "SSH config"), ("containers", "containers")])]
TOOLS = [("Ours", "cbom-scan"), ("FindCrypt (YARA)", "yara-findcrypt"), ("signsrch", "signsrch"), ("CryptoAnalysis", "cryptoanalysis"),
         ("CBOMkit-theia", "cbomkit-theia"), ("ssh-audit", "ssh-audit"), ("sslyze", "sslyze"), ("testssl.sh", "testssl.sh")]
INK, MUTED, GRID = "#1d1d1b", "#52514e", "#c9c8c2"
cmap = LinearSegmentedColormap.from_list("blue", ["#e9f1fb", "#86b6ef", "#2a78d6", "#104281"])
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 6})

cols, gx, x = [], [], 0.0
for g, cs in GROUPS:
    start = x
    for key, lab in cs:
        cols.append((x, key, lab)); x += 1
    gx.append((g, start, x)); x += 0.35
W = x - 0.35
fig, ax = plt.subplots(figsize=(4.95, 2.35))
for i, (name, t) in enumerate(TOOLS):
    y = i + (0.25 if i >= 1 else 0)          # small gap under our row
    ax.text(-0.15, y + .5, name, ha="right", va="center", fontsize=7, color=INK, fontweight="bold" if t == "cbom-scan" else "normal")
    for cx, key, lab in cols:
        v = R.get((t, key), "absent")
        if v == "absent":
            ax.text(cx + .5, y + .5, "·", ha="center", va="center", color="#b5b4ae", fontsize=8)
            continue
        if v is None:
            ax.add_patch(plt.Rectangle((cx + .05, y + .07), .9, .86, facecolor="#f4f4f2", edgecolor="none"))
            ax.text(cx + .5, y + .5, "n/m", ha="center", va="center", color="#9a9994", fontsize=5)
            continue
        ax.add_patch(plt.Rectangle((cx + .05, y + .07), .9, .86, facecolor=cmap(v), edgecolor="none"))
        ax.text(cx + .5, y + .5, f"{v:.2f}".lstrip("0") if v < 1 else "1.0", ha="center", va="center",
                color="white" if v > .5 else INK, fontsize=6.1, fontweight="bold" if t == "cbom-scan" else "normal")
ax.plot([-1.9, W], [1.12, 1.12], color=MUTED, lw=.6)
top = -0.15
for cx, key, lab in cols:
    ax.text(cx + .5, top, lab, ha="left", va="bottom", rotation=55, fontsize=6.6, color=INK, rotation_mode="anchor")
for g, a, b in gx:
    ax.plot([a + .08, b - .08], [len(TOOLS) + .45, len(TOOLS) + .45], color=GRID, lw=.8)
    ax.text((a + b) / 2, len(TOOLS) + .75, g, ha="center", va="top", fontsize=7, color=MUTED)
ax.set_xlim(-2.0, W + .1); ax.set_ylim(len(TOOLS) + 1.2, -2.6)
ax.axis("off")
fig.savefig(Path(__file__).with_name("fig_v6.pdf"), bbox_inches="tight")
fig.savefig(Path(__file__).with_name("fig_v6.png"), bbox_inches="tight", dpi=220)
print("ok", {k: N[k] for k in N if k[0] in ("ssh-audit", "sslyze", "testssl.sh")})
