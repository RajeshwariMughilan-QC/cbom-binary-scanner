"""Score the stored run (run_20261019_114536_all-but-capa) with the current adapters under answer key v1 and v2.
No tool is re-run.  Writes scores_v1.json / scores_v2.json here.  usage: python rescore.py v1|v2"""
import json, os, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[3] / "crypto-bench"
os.environ["CB_GT_VERSION"] = sys.argv[1]
sys.path.insert(0, str(BENCH))
from adapters import all_adapters
from scorer.scoring import score_run
from scorer.vocabulary import Vocabulary
RUN = BENCH / "results" / "run_20261019_114536_all-but-capa"
meta = json.loads((RUN / "meta.json").read_text())
ads = [a for a in all_adapters() if any(t["name"] == a.name and t["available"] for t in meta["tools"])]
for a in ads:
    a._version = next(t["version"] for t in meta["tools"] if t["name"] == a.name)
s = score_run(BENCH, RUN, ads, Vocabulary(), splits=meta["splits"])
(HERE / f"scores_{sys.argv[1]}.json").write_text(json.dumps(s, indent=1))
for t, v in s["tools"].items():
    a = v["overall"]["algorithm"]; print(sys.argv[1], t, v["inputs_in_scope"], a["precision"], a["recall"], a["f1"])
