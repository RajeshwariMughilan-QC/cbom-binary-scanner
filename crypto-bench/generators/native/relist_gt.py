"""Re-derive listing-based native ground truth after a libnames.py or vocabulary change, without rebuilding.

Rewrites the answer-key files in place (ground_truth/<split>/, the one answer key, D17).
Library inputs get new `findings` and static programs new `also_present`,
from each library's selflist.json via the same path as programs.py.
Everything else is unchanged.

Run in WSL (selflists under $BLIBS, default /root/blibs), or pass
`--selflists` pointing at `<dir>/<libdir>/<variant>.json`. Prints changes.

    python generators/native/relist_gt.py [--selflists DIR] [--dry-run]
"""
import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import libnames  # noqa: E402
from core import F, VOCAB  # noqa: E402


def canon_for(names, libdir):
    """programs.names_to_canon: (canon ids, unmapped names)"""
    ok, bad = {}, []
    for n in libnames.normalise(libdir, names):
        cs = VOCAB.resolve(n)
        if not cs:
            bad.append(n)
            continue
        for c in cs:
            if c.kind == "crypto":
                ok[c.id] = c
    return ok, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selflists", default=os.environ.get("BLIBS", "/root/blibs"))
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    base = Path(a.selflists)

    def selflist(libdir, vn):
        for p in (base / libdir / vn / "selflist.json", base / libdir / f"{vn}.json"):
            if p.exists():
                try:
                    return json.loads(p.read_text())
                except ValueError:          # as programs.load_selflist: an unreadable listing is an empty one
                    return {"names": []}
        return None

    unmapped, changed, delta = {}, 0, {}
    for gtf in sorted(list((ROOT / "ground_truth" / "public").glob("native__*.json")) + list((ROOT / "ground_truth" / "holdout").glob("native__*.json"))):
        gt = json.loads(gtf.read_text(encoding="utf-8"))
        parts = gt["input_id"].split("/")
        if len(parts) < 5 or parts[1] not in ("libs", "apps"):
            continue
        libdir, vn = parts[2], parts[3]
        sl = selflist(libdir, vn)
        if sl is None or not sl.get("names"):
            continue
        canon, bad = canon_for(sl["names"], libdir)
        unmapped.setdefault(libdir, set()).update(bad)
        new = dict(gt)
        if parts[1] == "libs" and not gt.get("negative"):
            ev = f"{sl['command']} (library variant {vn}, selflist.json of the build)"
            new["findings"] = [F(cid, "present", ev, "native-library-content") for cid, c in sorted(canon.items())
                               if c.family not in ("Protocol", "Format") and c.kind == "crypto"]
            before = {f["algorithm"] for f in gt["findings"]}
            after = {f["algorithm"] for f in new["findings"]}
        elif parts[1] == "apps" and ".static." in parts[-1] and "also_present" in gt:
            new["also_present"] = sorted(canon.keys())
            before, after = set(gt["also_present"]), set(new["also_present"])
        else:
            continue
        dst = gtf
        if new == gt:
            continue
        changed += 1
        d = delta.setdefault(libdir, [set(), set()])
        d[0] |= after - before
        d[1] |= before - after
        if not a.dry_run:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes((json.dumps(new, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    if not a.dry_run:
        p = ROOT / "ground_truth" / "unmapped_library_names.json"
        old = json.loads(p.read_text())
        old.update({k: sorted(v) for k, v in unmapped.items()})
        p.write_bytes((json.dumps(old, indent=1) + "\n").encode("utf-8"))
    print(f"{changed} ground-truth files changed{' (dry run)' if a.dry_run else ''}")
    for lib, (add, rem) in sorted(delta.items()):
        print(f"  {lib}: +{len(add)} {sorted(add)}  -{len(rem)} {sorted(rem)}")


if __name__ == "__main__":
    main()
