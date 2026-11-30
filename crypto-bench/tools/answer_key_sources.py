"""Where every answer key comes from: one row per test file, plus a summary per generator.

    python tools/answer_key_sources.py          # also run by generators/finalize.py

Writes (crypto-bench root):
  ANSWER_KEY_SOURCES.csv  input file (path under inputs/), its answer-key file, split, type, layers, hiding,
                          generator script, how the key was made, how it was checked, counts, the key's derivation
  ANSWER_KEY_SOURCES.md   the same, grouped: one row per generator
"""
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# how each generator writes its answer key (DECISIONS D1, D6, D10, D18, D19, D26, D27)
SNIPPET = "generated from the same snippet table that wrote the program (D1): each snippet's call and the findings it implies"
HOW = {
    "native_programs": (SNIPPET + "; library contents not used by the program from the library's own build listing, as also_present (D6)",
                        "file facts checked with readelf / nm and GNU ld linker maps (D18, D19)"),
    "native_libraries": ("the library's own build-time listing (`openssl list`, `gcry_*_algo_name`, `nettle_get_ciphers()`, BOTAN_HAS_*, MBEDTLS_*_C, ...) (D1, D6)",
                         "file facts checked with readelf / nm (D18)"),
    "adversarial": ("custom implementation written for the benchmark; every constant computed from its definition (D10)",
                    "output of each implementation compared with a reference implementation when generated; failures are not emitted"),
    "windows_pe": (SNIPPET + "; CNG / CAPI identifiers are the real ones (D10)", "built with mingw-w64"),
    "go": (SNIPPET + " (Go standard library / golang.org/x/crypto)", "built with the pinned Go toolchains"),
    "jvm": (SNIPPET + " (JCA / BouncyCastle)", "built with OpenJDK"),
    "android": (SNIPPET + "; the APK signature (RSA-2048, SHA-256) is part of every APK's key", "built with the Android build tools"),
    "dotnet": (SNIPPET + " (.NET BCL)", "built with the .NET SDK"),
    "python": (SNIPPET + "; a bundled interpreter's OpenSSL is also_present by family", "scripts / .pyc / PyInstaller / Nuitka builds"),
    "rust": (SNIPPET + " (RustCrypto crates, pinned)", "built with cargo"),
    "certs_keys": ("the generation command's parameters (key type, size, curve, signature hash) of each certificate / key file",
                   "generated with openssl / ssh-keygen / keytool"),
    "keys_extra": ("the generation command's parameters of each key / certificate / config file", "generated, then parsed back"),
    "configs": ("the configuration text written by the generator, plus the server's documented defaults (named in the evidence)",
                "config text is the input itself"),
    "archives": ("union of the answer keys of the component files packed into the archive", "components' own checks"),
    "archives_grid": ("union of the answer keys of the component files packed into the archive", "components' own checks"),
    "negatives": ("no cryptography by construction; algorithm names that appear only as text are listed as decoys (must_not_report)",
                  "built"),
    "negatives_langs": ("no cryptography by construction; algorithm names in strings or look-alikes are decoys (must_not_report)",
                        "run before saving (D26)"),
    "realworld": ("real Debian package: method 2 = symbols of the shipped files (dynamic symbols, Debian debug symbols matched by build-id, "
                  "Go pclntab, script code) mapped by realworld/l7/rules.py; method 1 = the program's own algorithm listing; "
                  "doc = Debian description where neither applies (D27)", "evidence files in realworld/l7/evidence and realworld/l7/selfreport"),
}
NEW_THIS_ROUND = {"javascript", "php", "ruby", "jvm_libs", "dotnet_libs", "native_libs", "python_libs", "go_libs", "rust_libs", "crossbuild"}


def how_for(gen: str):
    if gen in NEW_THIS_ROUND:
        return SNIPPET, "run before saving (D26)"
    for k in sorted(HOW, key=len, reverse=True):
        if gen == k or gen.startswith(k):
            return HOW[k]
    return SNIPPET, "built"


def main():
    man = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    rows, groups = [], defaultdict(lambda: {"n": 0, "folders": set(), "script": "", "how": "", "check": "", "types": set(), "layers": defaultdict(int)})
    for it in man["inputs"]:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "__", it["id"])
        gt_path = None
        for split in ("public", "holdout"):
            p = ROOT / "ground_truth" / split / (safe + ".json")
            if p.exists():
                gt_path = p
                break
        if gt_path is None:
            from generators.core import safe_name  # noqa: E402  (same naming rule as the generators)
            for split in ("public", "holdout"):
                p = ROOT / "ground_truth" / split / (safe_name(it["id"]) + ".json")
                if p.exists():
                    gt_path = p
                    break
        gt = json.loads(gt_path.read_text(encoding="utf-8")) if gt_path else {}
        gen = it.get("generator", "")
        how, check = how_for(gen)
        text = " ".join([it.get("recipe", ""), gt.get("derivation", "")])
        m = re.search(r"(cross-compiled, not run|not run|compiled only)[^;]*?(\)|;[^;)]*?\)|$)", text)
        if m:
            check = m.group(0).strip().rstrip(")").strip() + (")" if m.group(0).count("(") > m.group(0).count(")") - 1 and "(" in m.group(0) else "")
        if check.startswith("cross-compiled"):
            check = "cross-compiled, not run (no emulator here); the x86-64 build of the same source was run"
        if gen == "realworld":
            km = re.search(r"Answer key source: (.*?)\. Built by", gt.get("derivation", ""))
            how = km.group(1) if km else how
        script = it.get("recipe", "").split(" ")[0].rstrip(":")
        rows.append({
            "input_file": "inputs/" + it["path"],
            "answer_key_file": gt_path.relative_to(ROOT).as_posix() if gt_path else "(missing)",
            "split": gt.get("split", it.get("split", "")), "type": it["type"], "group": it["group"],
            "layers": " ".join(gt.get("layers", [])), "hiding": " ".join(gt.get("hiding", [])),
            "generator_script": script, "how_the_key_was_made": how, "how_it_was_checked": check,
            "expected_findings": len(gt.get("findings", [])), "also_present": len(gt.get("also_present", [])),
            "must_not_report": len(gt.get("must_not_report", [])), "derivation": gt.get("derivation", ""),
        })
        g = groups[script or gen]
        g["n"] += 1
        g["folders"].add("inputs/" + "/".join(it["path"].split("/")[:2]) + "/")
        g["script"], g["types"] = script, g["types"] | {it["type"]}
        g["how"], g["check"] = (how if gen != "realworld" else HOW["realworld"][0]), how_for(gen)[1]
        for l in gt.get("layers", []):
            g["layers"][l.split("-")[0]] += 1
    cols = list(rows[0])
    with open(ROOT / "ANSWER_KEY_SOURCES.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: r["input_file"]))
    md = ["# Where each answer key comes from", "",
          f"{len(rows)} test files. One row per file, with its answer-key file: `ANSWER_KEY_SOURCES.csv` (written by `tools/answer_key_sources.py`).",
          "Below: one row per generator. No detection tool is ever used to make or correct a key (DECISIONS D1, D17).", "",
          "| generator | files | input folders | types | layers | how the key is made | how it was checked |", "|---|---:|---|---|---|---|---|"]
    for k, g in sorted(groups.items()):
        folders = ", ".join(sorted(g["folders"])[:4]) + (f" (+{len(g['folders']) - 4} more)" if len(g["folders"]) > 4 else "")
        layers = " ".join(f"{l} {n}" for l, n in sorted(g["layers"].items()))
        md.append(f"| `{g['script']}` | {g['n']} | {folders} | {', '.join(sorted(g['types']))} | {layers} | {g['how']} | {g['check']} |")
    (ROOT / "ANSWER_KEY_SOURCES.md").write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    print(f"ANSWER_KEY_SOURCES.csv: {len(rows)} rows; ANSWER_KEY_SOURCES.md: {len(groups)} generators")


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    main()
