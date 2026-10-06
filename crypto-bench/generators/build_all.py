#!/usr/bin/env python3
"""Runs every generator in the right environment (Windows host or WSL Ubuntu) and nothing else.

    python generators/build_all.py [--steps a,b,c] [--with-libs]

Steps marked `libs` build third-party libraries from source (hours); they are skipped unless --with-libs is given
(the built libraries are cached in WSL under /root/blibs and verified by the source sha256 in sources.lock.json).
"""
import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable

# name, environment, script + args, needs-libs
STEPS = [
    ("native-libs", "wsl", "generators/native/libs.py build", "libs"),
    ("native-programs", "wsl", "generators/native/programs.py programs", ""),
    ("native-libraries", "wsl", "generators/native/programs.py libraries", ""),
]
STEPS_FILE = ROOT / "generators" / "steps.txt"
if STEPS_FILE.exists():           # extra steps registered by later milestones (kept in a plain file so each module stays independent)
    for line in STEPS_FILE.read_text().splitlines():
        line = line.split("#")[0].strip()
        if line:
            n, e, s, *rest = [x.strip() for x in line.split("|")]
            STEPS.append((n, e, s, rest[0] if rest else ""))


def wsl_path(p):
    s = str(p).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", s)
    return f"/mnt/{m.group(1).lower()}/{m.group(2)}" if m else s


def run_step(name, env, script, flag):
    t0 = time.time()
    parts = script.split()
    if env == "win":
        cmd = [PY, str(ROOT / parts[0])] + parts[1:]
        r = subprocess.run(cmd, cwd=ROOT)
    else:
        passenv = []
        for k in ("BENCH_INPUTS", "BENCH_GT_DIR", "BENCH_PARTS_DIR"):
            if k in os.environ:
                passenv.append(f"{k}={wsl_path(os.environ[k])}")
        cmd = ["wsl", "-d", "Ubuntu", "-u", "root", "--", "env"] + passenv + ["python3", wsl_path(ROOT / parts[0])] + parts[1:]
        r = subprocess.run(cmd, cwd=ROOT)
    print(f"[{name}] exit {r.returncode} in {time.time() - t0:.0f}s", flush=True)
    return r.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps")
    ap.add_argument("--with-libs", action="store_true")
    a = ap.parse_args()
    want = set(a.steps.split(",")) if a.steps else None
    rc = 0
    for name, env, script, flag in STEPS:
        if want and name not in want:
            continue
        if flag == "libs" and not a.with_libs and not (want and name in want):
            print(f"[{name}] skipped (third-party library build; pass --with-libs)")
            continue
        code = run_step(name, env, script, flag)
        if code:
            print(f"[{name}] FAILED", file=sys.stderr)
            rc = code
    sys.exit(rc)


if __name__ == "__main__":
    main()
