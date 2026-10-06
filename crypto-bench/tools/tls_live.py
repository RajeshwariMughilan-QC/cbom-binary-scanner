#!/usr/bin/env python3
"""Live lane for nginx configuration inputs: start nginx with the config on a loopback port (self-signed RSA-2048 certificate generated
here), run sslyze or testssl.sh against it, print one JSON document, stop nginx.   usage: tls_live.py <sslyze|testssl> <config-or-tar>"""
import json, os, re, shutil, signal, subprocess, sys, tarfile, tempfile, time

tool, src = sys.argv[1], sys.argv[2]
d = tempfile.mkdtemp(prefix="tlslive")
out = {"tool": tool, "error": None, "result": None}
nginx = None
try:
    if src.endswith(".tar"):
        with tarfile.open(src) as t:
            t.extractall(d)
        conf = os.path.join(d, "nginx.conf")
    else:
        conf = os.path.join(d, "nginx.conf")
        shutil.copyfile(src, conf)
    key, crt = os.path.join(d, "server.key"), os.path.join(d, "server.crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-subj", "/CN=bench.example", "-days", "2"], capture_output=True)
    dh = os.path.join(d, "dh.pem")
    text = open(conf).read()
    if "ssl_dhparam" in text:
        subprocess.run(["openssl", "dhparam", "-dsaparam", "-out", dh, "2048"], capture_output=True)
    port = 20000 + os.getpid() % 20000
    text = re.sub(r"ssl_certificate\s+[^;]+;", f"ssl_certificate {crt};", text)
    text = re.sub(r"ssl_certificate_key\s+[^;]+;", f"ssl_certificate_key {key};", text)
    text = re.sub(r"ssl_dhparam\s+[^;]+;", f"ssl_dhparam {dh};", text)
    text = re.sub(r"listen\s+\d+\s+ssl", f"listen 127.0.0.1:{port} ssl", text)
    open(conf, "w").write(text)
    t = subprocess.run(["nginx", "-t", "-c", conf, "-p", d, "-e", os.path.join(d, "err.log"), "-g", f"pid {d}/n.pid; daemon off;"], capture_output=True, text=True)
    if t.returncode:
        out["error"] = "nginx rejected the configuration: " + t.stderr.strip()[-300:]
    else:
        nginx = subprocess.Popen(["nginx", "-c", conf, "-p", d, "-e", os.path.join(d, "err.log"), "-g", f"pid {d}/n.pid; daemon off;"], stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        if tool == "sslyze":
            jo = os.path.join(d, "sslyze.json")
            r = subprocess.run(["/root/benchtools/venv/bin/sslyze", "--json_out", jo, "--sslv2", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3", f"127.0.0.1:{port}"], capture_output=True, text=True, timeout=240)
            try:
                out["result"] = json.load(open(jo))
            except Exception:
                out["error"] = "sslyze produced no JSON: " + (r.stdout + r.stderr)[-300:]
        else:
            jo = os.path.join(d, "testssl.json")
            r = subprocess.run(["/root/benchtools/testssl.sh/testssl.sh", "--warnings", "off", "--color", "0", "--jsonfile", jo, "-p", "-E", f"127.0.0.1:{port}"], capture_output=True, text=True, timeout=280)
            try:
                out["result"] = json.load(open(jo))
            except Exception:
                out["error"] = "testssl produced no JSON: " + (r.stdout + r.stderr)[-300:]
finally:
    if nginx:
        nginx.terminate()
        try:
            nginx.wait(5)
        except Exception:
            nginx.kill()
    shutil.rmtree(d, ignore_errors=True)
print(json.dumps(out))
