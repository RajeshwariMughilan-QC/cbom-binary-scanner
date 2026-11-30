"""Live progress of a bin-analyzer benchmark run, from the result cache (narrow enough for a browser terminal).

    python3 tools/progress.py            # redraws every 10 s; Ctrl-C to quit (the run keeps going)
    python3 tools/progress.py --once

Counts an input as done when results/cache/bin-analyzer/<newest fingerprint>/<sha256>.raw.json exists;
error / timeout come from that record.  Per-type rows follow the manifest's `type`.
"""
import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
W = 30


def bar(done, total):
    n = int(W * done / total) if total else W
    return "[" + "#" * n + "-" * (W - n) + "]"


def snapshot():
    inputs = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))["inputs"]
    dirs = [d for d in (ROOT / "results" / "cache" / "bin-analyzer").glob("*") if d.is_dir()]
    cache = max(dirs, key=lambda d: d.stat().st_mtime) if dirs else None
    have = {p.name[:-9]: p for p in cache.glob("*.raw.json")} if cache else {}
    tot, done, err, tmo = Counter(), Counter(), Counter(), Counter()
    for it in inputs:
        t = it["type"]
        tot[t] += 1
        p = have.get(it["sha256"])
        if p:
            done[t] += 1
            try:
                r = json.loads(p.read_text(encoding="utf-8"))
                if r.get("timeout"):
                    tmo[t] += 1
                elif r.get("error"):
                    err[t] += 1
            except Exception:
                pass
    return tot, done, err, tmo


def draw():
    tot, done, err, tmo = snapshot()
    T, D = sum(tot.values()), sum(done.values())
    out = [time.strftime("%H:%M:%S") + "  bin-analyzer on the testbed",
           f"ALL          {bar(D, T)} {D:>5}/{T:<5} {100 * D / T:5.1f}%  err {sum(err.values())}  timeout {sum(tmo.values())}", ""]
    for t in sorted(tot):
        out.append(f"{t[:12]:<12} {bar(done[t], tot[t])} {done[t]:>5}/{tot[t]:<5} "
                   + (f"err {err[t]} " if err[t] else "") + (f"timeout {tmo[t]}" if tmo[t] else ""))
    return "\n".join(out)


if __name__ == "__main__":
    if "--once" in sys.argv:
        print(draw())
        sys.exit()
    try:
        while True:
            s = draw()
            print("\033[2J\033[H" + s, flush=True)
            time.sleep(10)
    except KeyboardInterrupt:
        pass
