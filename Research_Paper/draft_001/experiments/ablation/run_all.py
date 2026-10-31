"""Run scan_lanes.py on every benchmark input, one process per input; resumable.

usage: python run_all.py <out_root> [--jobs 6] [--timeout 300]"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
BENCH = REPO / "crypto-bench"
PY = REPO / ".venv" / "Scripts" / "python.exe"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))
from scorer.scoring import safe  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out_root")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args()
    out = Path(a.out_root)
    out.mkdir(parents=True, exist_ok=True)
    inputs = json.loads((BENCH / "manifest.json").read_text())["inputs"]
    todo = [i for i in inputs if not (out / "full" / "cbom-scan" / f"{safe(i['id'])}.raw.json").exists()]
    log = (out / "lanes.jsonl").open("a", encoding="utf-8")
    print(f"{len(inputs)} inputs, {len(todo)} to do", flush=True)

    def one(i):
        sid = safe(i["id"])
        try:
            p = subprocess.run([str(PY), str(HERE / "scan_lanes.py"), str(BENCH / "inputs" / i["path"]), str(out), sid],
                               capture_output=True, text=True, timeout=a.timeout)
            line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else json.dumps({"id": sid, "err": f"exit {p.returncode}: {p.stderr[-200:]}"})
        except subprocess.TimeoutExpired:
            line = json.dumps({"id": sid, "err": "timeout"})
            for d in out.iterdir():                # recorded as a timeout in every configuration, never as "found nothing"
                if d.is_dir():
                    (d / "cbom-scan").mkdir(parents=True, exist_ok=True)
                    (d / "cbom-scan" / f"{sid}.raw.json").write_text(json.dumps(
                        {"input_path": i["path"], "cmd": "scan_lanes", "exit_code": None, "stdout": "", "stderr": "", "duration_s": a.timeout,
                         "peak_rss_kb": None, "error": None, "timeout": True, "skipped": None, "extra": {}}), encoding="utf-8")
        return line

    t0, n = time.time(), 0
    with ThreadPoolExecutor(a.jobs) as ex:
        for f in as_completed([ex.submit(one, i) for i in todo]):
            log.write(f.result() + "\n")
            n += 1
            if n % 200 == 0:
                log.flush()
                print(f"{n}/{len(todo)} {time.time() - t0:.0f}s", flush=True)
    log.close()
    print("done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
