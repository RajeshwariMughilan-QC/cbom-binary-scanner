#!/usr/bin/env python3
"""Runs a command, enforces a timeout and prints '@@MEASURE {json}' (wall seconds, peak RSS KiB, rc) to stderr.
Used by adapters for tools that live in WSL.  usage: measure.py <timeout_s> [env K=V ...] cmd args..."""
import json, os, resource, subprocess, sys, time
timeout = int(sys.argv[1]); argv = sys.argv[2:]
env = dict(os.environ)
if argv and argv[0] == "env":
    argv = argv[1:]
    while argv and "=" in argv[0] and not argv[0].startswith("/"):
        k, v = argv[0].split("=", 1); env[k] = v; argv = argv[1:]
t0 = time.time(); to = False
p = subprocess.Popen(argv, env=env, stdout=sys.stdout, stderr=sys.stderr, start_new_session=True)
try:
    rc = p.wait(timeout=timeout)
except subprocess.TimeoutExpired:
    to = True; rc = -9
    try:
        os.killpg(p.pid, 9)
    except Exception:
        p.kill()
    p.wait()
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
sys.stderr.write("\n@@MEASURE " + json.dumps({"wall": round(time.time() - t0, 3), "rss_kb": ru.ru_maxrss, "rc": rc, "timeout": to}) + "\n")
sys.stderr.flush()
sys.exit(0)
