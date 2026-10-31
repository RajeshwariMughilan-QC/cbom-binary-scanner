"""Score every variant's CBOM against the program's ground truth and add byte-level facts.

    .venv/Scripts/python.exe experiment_optimization_do/analyze.py [scans_dir]

Reads build_log.tsv, bin/, facts/, <scans_dir>/ (default scans/, from scripts/scan_dir.py) and
ground_truth.json; writes results.csv and results.md (results_<scans_dir>.* for any other dir).
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GT = json.loads((HERE / "ground_truth.json").read_text(encoding="utf-8"))

# The whole 16-byte table only exists contiguously if it stayed a table.
SIGMA = b"expand 32-byte k"
# First row of DES S1 (Go stores [8][4][16]uint8).
DES_SBOX1 = bytes([14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7])


def findings(scans: Path, variant: str) -> list[dict]:
    p = scans / f"{variant}.cbom.json"
    return json.loads(p.read_text(encoding="utf-8"))["findings"] if p.exists() else []


def names(found: list[dict]) -> set[str]:
    """Algorithm names, plus `name/mode` where a mode was reported (AES with
    mode GCM is AES-GCM)."""
    out = set()
    for f in found:
        if f.get("type") != "algorithm":
            continue
        out.add(f["name"].lower())
        if f.get("mode"):
            out.add(f"{f['name'].lower()}/{f['mode'].lower()}")
    return out


def chacha_constant_hit(found: list[dict]) -> str:
    """Where the Salsa20/ChaCha constant was found (a family finding with a section), if anywhere.

    A hit with no section is x/crypto vendored into crypto/tls. In static builds
    libgo's chacha20 has the same constant, so only dynamic-libgo builds isolate
    the hand-written code."""
    for f in found:
        name = f["name"].lower()
        if "chacha" in name or "salsa20" in name:
            secs = sorted({loc.split("!", 1)[1] for loc in f.get("locations", []) if "!" in loc})
            if secs:
                return f"{f['name']}@{','.join(secs)}"
    return ""


def nm_has(variant: str, needle: str) -> bool:
    p = HERE / "facts" / f"{variant}.nm"
    return p.exists() and needle in p.read_text(encoding="utf-8", errors="replace")


def nm_count(variant: str) -> int:
    p = HERE / "facts" / f"{variant}.nm"
    return sum(1 for _ in p.open(encoding="utf-8", errors="replace")) if p.exists() else 0


def main() -> None:
    scans_name = sys.argv[1] if len(sys.argv) > 1 else "scans"
    scans = HERE / scans_name
    suffix = "" if scans_name == "scans" else f"_{scans_name}"
    with open(HERE / "build_log.tsv", encoding="utf-8") as fh:
        builds = list(csv.DictReader(fh, delimiter="\t"))
    # ChaCha20 is scored separately (chacha_constant_hit): a name match would
    # credit the vendored copy.
    expected = {
        k: [a.lower() for a in v] for k, v in GT["used"].items() if not k.startswith("ChaCha20")
    }
    every_expected = {a for alts in expected.values() for a in alts}
    rows = []
    for b in builds:
        v = b["variant"]
        if b["status"] != "ok":
            continue
        data = (HERE / "bin" / v).read_bytes()
        found = findings(scans, v)
        named = names(found)
        # What this build cannot contain (build.sh: GCC 9's libgo predates crypto/ed25519).
        excluded = set(filter(None, (b.get("gt_exclude") or "").split(",")))
        wanted = {k: alts for k, alts in expected.items() if k not in excluded}
        hit = sorted(k for k, alts in wanted.items() if named & set(alts))
        miss = sorted(set(wanted) - set(hit))
        rows.append(
            {
                "variant": v,
                "compiler": "gc" if v.startswith("gc_") else "gccgo",
                "flags": b["flags"],
                "size_bytes": len(data),
                "symbols": nm_count(v),
                "findings": len(found),
                "gt_recall": f"{len(hit)}/{len(wanted)}",
                "gt_missed": " ".join(miss),
                "chacha_constant_hit": chacha_constant_hit(found) or "-",
                "DES_reported": "des" in named,
                "3DES_reported": "3des" in named,
                "extra_algorithms": len({n for n in named if "/" not in n} - every_expected),
                "sym_unusedLegacyDES": nm_has(v, "unusedLegacyDES"),
                "sym_des.NewCipher": nm_has(v, "des.NewCipher"),
                "sym_main.chacha20Block": nm_has(v, "chacha20Block"),
                "sym_main.quarterRound": nm_has(v, "quarterRound"),
                "sym_main.sigma": nm_has(v, "main.sigma"),
                "sigma_table_bytes": data.count(SIGMA),
                "des_sbox_bytes": data.count(DES_SBOX1),
                "go_buildinfo": b"\xff Go buildinf:" in data,
                "crypto/des_string": data.count(b"crypto/des") + data.count(b"crypto_1des"),
            }
        )
    cols = list(rows[0])
    with open(HERE / f"results{suffix}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    md = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    md += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    (HERE / f"results{suffix}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
