"""Compare native ground truth with file facts (DECISIONS D16/D17). Reports only; changes nothing.

Reads the answer key and build/gt_facts.json, never
tool output. Every case goes to blind adjudication (tools/audit_sample.py).

    python tools/gt_check.py [--facts build/gt_facts.json]

Checks:
  C1 link type     labelled dynamic, but the library code is in the file
  C2 no reference  an expected `called`/`linked_only` item with no API reference in the file (over-claim)
  C3 dead helpers  library imports used only by unused helpers: unlabelled `linked_only` code (under-claim)
  C4 also_present  static-program entries not backed by a linked object (object listings only)
"""
import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "generators" / "native"))
sys.path.insert(0, str(ROOT / "generators"))

CRYPTO_LIB = re.compile(r"lib(crypto|mbedcrypto|wolfssl|sodium|gcrypt|nettle|hogweed|tomcrypt|oqs|monocypher|bearssl|blake3|argon2)\b")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--facts", default=str(ROOT / "build" / "gt_facts.json"))
    a = ap.parse_args()
    import libnames
    from programs import FAMILIES
    from scorer.scoring import load_ground_truth
    from scorer.vocabulary import Vocabulary
    vocab = Vocabulary()
    lf = ROOT / "build" / "gt_linkfacts.json"
    linkfacts = json.loads(lf.read_text()) if lf.exists() else {}

    def fam(name):
        cs = vocab.resolve(name)
        return cs[0].family if cs and cs[0].kind == "crypto" and cs[0].family not in ("Protocol", "Format") else None

    def linked_families(rows_):
        """`{family: source paths}` for linked members (tokens: path parts, with and without `_`/`-` splits)."""
        out_ = defaultdict(set)
        for r in rows_:
            for p in r["sources"]:
                parts = re.sub(r"\.(c|cc|cpp|S|s|asm|pl|in)$", "", p).replace("\\", "/").split("/")
                toks = set(parts) | {t for x in parts for t in re.split(r"[_\-.]", x) if t}
                for t in toks:
                    f_ = fam(t)
                    if f_:
                        out_[f_].add(p)
        return out_

    allf = json.loads(Path(a.facts).read_text())
    facts, libsyms_all = allf["programs"], allf["library_symbols"]
    gts = load_ground_truth(ROOT)

    rows = defaultdict(list)
    not_checkable = Counter()
    for iid, g in sorted(gts.items()):
        if not iid.startswith("native/apps/") or iid not in facts:
            continue
        _, _, libdir, variant, fname = iid.split("/")
        f = facts[iid]
        src = f.get("src")
        if libdir not in FAMILIES or not src:
            not_checkable["no generated source"] += 1
            continue
        libsyms = set(libsyms_all.get(f"{libdir}/{variant}", []))
        link = "dyn" if ".dyn." in fname else "static"
        twin = facts.get(re.sub(r"\.stripped$", ".unstripped", iid), {})
        stem = fname.rsplit(".", 2)[0]
        lo = stem.split("__lo-", 1)[1] if "__lo-" in stem else None
        keys = [k for k in stem.split("__lo-")[0].split("+") if k in src["run"]]
        imports, defined = set(f["imports"]), set(twin.get("defined", []))
        seen = imports | defined

        def closure(ids):
            ids, done = set(ids), set()
            while True:
                new = {h for h in src["helpers"] if h in ids and h not in done}
                if not new:
                    return ids, done
                done |= new
                for h in new:
                    ids |= set(src["helpers"][h])

        used_ids, used_helpers = closure(set().union(*(src["run"][k] for k in keys)) if keys else set())

        # C1 labelled dynamic, but no shared crypto library is needed (its code was linked in)
        if link == "dyn" and not any(CRYPTO_LIB.match(n) for n in f["needed"]):
            rows["C1"].append((iid, f"needed={f['needed']}"))

        # C2 an expected called / linked_only item whose library references are all absent from the file
        if "lto" in g.tags:
            not_checkable["C2 under LTO (library code inlined, symbols gone)"] += 1
        elif link == "dyn" or twin:
            for k in keys:
                lib_ids = closure(src["run"][k])[0] & libsyms
                if lib_ids and not lib_ids & seen:
                    rows["C2"].append((iid, f"called {k}: none of {sorted(lib_ids)[:4]} in the file"))
            if lo:
                lib_ids = set(src["sink"]) & libsyms
                if lib_ids and not lib_ids & seen:
                    rows["C2"].append((iid, f"linked_only {lo}: {sorted(lib_ids)} not in the file"))

        # C3 (dynamic) library imports referenced only by unused preamble helpers
        if link == "dyn":
            dead = defaultdict(set)
            for imp in (imports & libsyms) - used_ids - set(src["sink"]):
                for h, ids in src["helpers"].items():
                    if h not in used_helpers and imp in ids:
                        dead[h].add(imp)
            if dead:
                rows["C3"].append((iid, "; ".join(f"{h}: {', '.join(sorted(v))}" for h, v in sorted(dead.items()))))

        # C4 / C5 from the linker map (tools/gt_linkfacts.py): families whose code the linker included, from the source paths of the
        # linked members (path tokens resolved through the vocabulary; family level, so rows are candidates, not corrections)
        if link == "static" and iid in linkfacts:
            linked = linked_families(linkfacts[iid])
            ap_fams = {fam(x) for x in (g.also_present or [])} - {None}
            exp_fams = {fam(f.algorithm) for f in g.findings} - {None}
            for x in sorted(set(g.also_present or [])):
                if fam(x) and fam(x) not in linked:
                    rows["C4"].append((iid, x))
            for fm in sorted(set(linked) - ap_fams - exp_fams):
                rows["C5"].append((iid, f"{fm} (linked from {', '.join(sorted(linked[fm])[:2])})"))
        elif link == "static" and g.also_present:
            if libdir.startswith("libtomcrypt") and twin:
                members = {re.sub(r"^.*\((.*)\.o\)$", r"\1", m) for m in twin.get("members", [])}
                for item in g.also_present:
                    stems = {s_ for s_, names in libnames.LIBTOMCRYPT.items() for n in names if vocab.resolve(n) and vocab.resolve(n)[0].id == item}
                    if stems and not any(m == s_ or m.startswith(s_ + "_") for s_ in stems for m in members):
                        rows["C4"].append((iid, item))
            else:
                not_checkable[libdir] += len(g.also_present)

    out = ROOT / "report" / "gt_check"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"current.json").write_text(json.dumps({k: v for k, v in rows.items()}, indent=1))
    lines = [f"# Ground-truth check against file facts - answer key current\n",
             "Reads ground truth and file/source facts (tools/gt_facts.py); no tool output.  Every row is a "
             "*candidate* for blind adjudication, not a correction.\n",
             "| check | meaning | direction | inputs |", "|---|---|---|---|"]
    meaning = {"C1": ("labelled dynamic, library linked in", "mislabelled input"), "C2": ("expected item, no reference in the file", "over-claim (hurts recall)"),
               "C3": ("library imports only from unused helpers (unlabelled linked_only)", "under-claim (hurts precision)"),
               "C4": ("also_present entry whose family has no linked code", "over-neutralised (helps over-reporters)"),
               "C5": ("family whose code is linked, neither expected nor also_present", "under-claim (hurts precision)")}
    for c in ("C1", "C2", "C3", "C4", "C5"):
        lines.append(f"| {c} | {meaning[c][0]} | {meaning[c][1]} | {len({r[0] for r in rows.get(c, [])})} |")
    lines.append(f"\nnot checkable: {sum(not_checkable.values())} "
                 f"({', '.join(f'{k} {v}' for k, v in not_checkable.most_common())})\n")
    for c in ("C1", "C2", "C3", "C4", "C5"):
        lines.append(f"\n## {c} examples\n")
        lines += [f"- `{i}`: {d}" for i, d in rows.get(c, [])[:15]]
    (out / f"current.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:15]))


if __name__ == "__main__":
    main()
