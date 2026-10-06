#!/usr/bin/env python3
"""usage: mobsf_client.py <url> <apikey> <apk>  -> prints the MobSF JSON report (requires a live MobSF server)"""
import json, sys, urllib.parse, urllib.request, uuid
url, key, apk = sys.argv[1:4]
b = uuid.uuid4().hex
body = (f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{apk.split('/')[-1]}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode() + open(apk, "rb").read() + f"\r\n--{b}--\r\n".encode()
r = urllib.request.Request(url + "/api/v1/upload", body, {"Authorization": key, "Content-Type": f"multipart/form-data; boundary={b}"})
up = json.load(urllib.request.urlopen(r, timeout=600))
d = urllib.parse.urlencode({"hash": up["hash"]}).encode()
urllib.request.urlopen(urllib.request.Request(url + "/api/v1/scan", d, {"Authorization": key}), timeout=1800).read()
print(urllib.request.urlopen(urllib.request.Request(url + "/api/v1/report_json", d, {"Authorization": key}), timeout=600).read().decode())
