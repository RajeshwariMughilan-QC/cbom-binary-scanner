"""Score every ablation configuration with the benchmark's own scorer (answer key v1, both splits).
usage: python score_ablation.py <abl_root>   -> ablation_scores.json next to this script"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[3] / "crypto-bench"
sys.path.insert(0, str(BENCH))
os.environ.setdefault("CB_GT_VERSION", "v1")
from adapters import all_adapters            # noqa: E402
from scorer.scoring import score_run         # noqa: E402
from scorer.vocabulary import Vocabulary     # noqa: E402

KEEP_TAGS = ("stripped", "unstripped", "static-link", "dynamic-link", "linked-only-variant")


def lvl(d):
    return {k: d[k] for k in ("precision", "recall", "f1", "tp", "fp", "fn")}


def main() -> int:
    root = Path(sys.argv[1])
    vocab = Vocabulary()
    ad = next(a for a in all_adapters() if a.name == "cbom-scan")
    ad._version = "ablation"
    out = {}
    for cfg in sorted(p.name for p in root.iterdir() if (p / "cbom-scan").is_dir()):
        s = score_run(BENCH, root / cfg, [ad], vocab, splits=("public", "holdout"))["tools"]["cbom-scan"]
        o = s["overall"]
        out[cfg] = {
            "overall": {"processed": o["processed"], "errors": o["errors"], "timeouts": o["timeouts"],
                        **{lv: lvl(o[lv]) for lv in ("family", "algorithm", "parameters")}, "decoy_hits": o["decoy_hits"]},
            "by_category": {c: {lv: lvl(v[lv]) for lv in ("family", "algorithm", "parameters")} for c, v in s["by_category"].items()},
            "by_tag": {t: {lv: lvl(v[lv]) for lv in ("algorithm",)} for t, v in s["by_tag"].items() if t in KEEP_TAGS},
            "by_type": {t: {lv: lvl(v[lv]) for lv in ("algorithm",)} for t, v in s["by_type"].items()},
        }
        a = o["algorithm"]
        print(f"{cfg:16} alg P={a['precision']} R={a['recall']} F1={a['f1']}", flush=True)
    (HERE / "ablation_scores.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
