"""Robustness slices (E2) and runtime/size data (E3) from the stored v1 run. No tool is re-run."""
import json, re, sys, collections
from pathlib import Path
REPO = Path(__file__).resolve().parents[4]
RUN = REPO / "crypto-bench/report/run_20261019_114536_all-but-capa"
OUT = Path(__file__).resolve().parent
TOOLS = ["cbom-scan", "yara-findcrypt", "signsrch"]
rows = [json.loads(l) for l in open(RUN / "per_input.jsonl", encoding="utf-8")]
by = collections.defaultdict(dict)
for r in rows:
    if r["tool"] in TOOLS:
        by[r["input"]][r["tool"]] = r
common = [i for i, d in by.items() if all(t in d and d[t]["status"] == "ok" for t in TOOLS)]
def arch(i):
    for a in ("aarch64", "armv7", "i386", "x86_64"):
        if a in i: return a
    return None
SLICES = [("unstripped", lambda r: "unstripped" in r["tags"]), ("stripped", lambda r: "stripped" in r["tags"]),
          ("dynamic link", lambda r: "dynamic-link" in r["tags"]), ("static link", lambda r: "static-link" in r["tags"]),
          ("-O0", lambda r: "O0" in r["tags"]), ("-O2", lambda r: "O2" in r["tags"]), ("-O3", lambda r: "O3" in r["tags"]), ("-Os", lambda r: "Os" in r["tags"]),
          ("gcc", lambda r: "gcc" in r["tags"]), ("clang", lambda r: "clang" in r["tags"]),
          ("x86-64", lambda r: arch(r["input"]) == "x86_64"), ("AArch64", lambda r: arch(r["input"]) == "aarch64"),
          ("ARMv7", lambda r: arch(r["input"]) == "armv7"), ("i386", lambda r: arch(r["input"]) == "i386"),
          ("LTO", lambda r: "lto" in r["tags"]), ("HW crypto off", lambda r: "hw-crypto-off" in r["tags"]),
          ("custom impl.", lambda r: "custom-implementation" in r["tags"]), ("XOR-encoded", lambda r: "constants-xor" in r["tags"]),
          ("Go", lambda r: r["type"] == "go"), ("Rust", lambda r: r["type"] == "rust")]
res = []
for name, f in SLICES:
    row = {"slice": name}
    ids = [i for i in common if f(by[i]["cbom-scan"])]
    row["n"] = len(ids)
    for t in TOOLS:
        tp = sum(by[i][t]["alg"][0] for i in ids); fp = sum(by[i][t]["alg"][1] for i in ids); fn = sum(by[i][t]["alg"][2] for i in ids)
        row[t] = {"P": tp / (tp + fp) if tp + fp else None, "R": tp / (tp + fn) if tp + fn else None, "tp": tp, "fp": fp, "fn": fn}
    res.append(row)
(OUT / "slices.json").write_text(json.dumps({"common_inputs": len(common), "slices": res}, indent=1))
print("common", len(common))
for r in res:
    print(f'{r["slice"]:15} n={r["n"]:5} ' + "  ".join(f'{t[:6]} P={r[t]["P"] or 0:.2f} R={r[t]["R"] or 0:.2f}' for t in TOOLS))
# E3: runtime vs size for every tool and input
man = {i["id"]: i["size"] for i in json.loads((REPO / "crypto-bench/manifest.json").read_text())["inputs"]}
rt = [{"tool": r["tool"], "size": man.get(r["input"]), "dur": r["duration_s"], "rss_kb": r["rss_kb"], "status": r["status"]} for r in rows]
(OUT / "runtime.json").write_text(json.dumps(rt))
