#!/usr/bin/env python3
"""Live lane for sshd_config inputs: start sshd with the config on a loopback port, audit it with ssh-audit, print JSON.
usage: ssh_live.py <sshd_config>"""
import json, os, re, shutil, subprocess, sys, tempfile, time
cfg = open(sys.argv[1]).read()
d = tempfile.mkdtemp(prefix="sshlive")
# sshd's privilege-separation directory lives on tmpfs, so every WSL restart removes it
os.makedirs("/run/sshd", mode=0o755, exist_ok=True)
out = {"sshd_test": None, "audit": None, "error": None}
try:
    keys = []
    for t, extra in (("ed25519", []), ("rsa", ["-b", "2048"]), ("ecdsa", ["-b", "256"]), ("dsa", [])):
        kf = os.path.join(d, "hk_" + t)
        subprocess.run(["ssh-keygen", "-q", "-t", t, "-N", "", "-f", kf] + extra, check=False, capture_output=True)
        if os.path.exists(kf):
            keys.append(kf)
    lines = [l for l in cfg.splitlines() if not re.match(r"\s*(Port|HostKey|PidFile|Protocol|ListenAddress|UsePAM|AuthorizedKeysFile)\b", l, re.I)]
    # global directives must precede Match blocks
    head, tail = [], []
    inmatch = False
    for l in lines:
        if re.match(r"\s*Match\b", l, re.I): inmatch = True
        (tail if inmatch else head).append(l)
    port = 20000 + os.getpid() % 20000
    pre = [f"Port {port}", "ListenAddress 127.0.0.1", f"PidFile {d}/sshd.pid"] + [f"HostKey {k}" for k in keys]
    path = os.path.join(d, "sshd_config")
    open(path, "w").write("\n".join(pre + head + tail) + "\n")
    t = subprocess.run(["/usr/sbin/sshd", "-t", "-f", path], capture_output=True, text=True)
    out["sshd_test"] = {"rc": t.returncode, "stderr": t.stderr[-500:]}
    if t.returncode:
        out["error"] = "sshd rejected the configuration: " + t.stderr.strip()[-300:]
    else:
        p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", path], stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        r = subprocess.run(["/root/benchtools/venv/bin/ssh-audit", "-j", "127.0.0.1", "-p", str(port)], capture_output=True, text=True, timeout=60)
        p.terminate(); p.wait()
        try:
            out["audit"] = json.loads(r.stdout)
        except Exception:
            out["error"] = "ssh-audit output unparseable: " + (r.stdout + r.stderr)[-300:]
finally:
    shutil.rmtree(d, ignore_errors=True)
print(json.dumps(out))
