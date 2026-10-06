"""sslyze and testssl.sh (live lane): the nginx configuration is served by a loopback nginx (tools/tls_live.py) and the scanner
reports what the server really negotiates.  Scored on `config-tls` inputs tagged nginx only; differences from the text-derived
ground truth are real findings about config-vs-behaviour, not adapter errors."""
import json
import re
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, ROOT, to_wsl_path, exec_wsl
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

PROTO_KEYS = {"ssl_2_0_cipher_suites": "SSLv2", "ssl_3_0_cipher_suites": "SSLv3", "tls_1_0_cipher_suites": "TLS-1.0", "tls_1_1_cipher_suites": "TLS-1.1", "tls_1_2_cipher_suites": "TLS-1.2", "tls_1_3_cipher_suites": "TLS-1.3"}
WEAKP = {"SSLv3": "sslv3-enabled", "TLS-1.0": "tls-1.0-enabled", "TLS-1.1": "tls-1.1-enabled"}


def iana_suite(name):
    """TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -> [(vocab name, params)]"""
    out = []
    n = name.upper()
    m = re.match(r"TLS_(ECDHE|DHE|ECDH|DH|RSA)(?:_(RSA|ECDSA|DSS))?_WITH_(.+)$", n)
    body = m.group(3) if m else n.replace("TLS_", "")
    if m:
        kx = {"ECDHE": "ECDH", "ECDH": "ECDH", "DHE": "DH", "DH": "DH", "RSA": "RSA"}[m.group(1)]
        out.append((kx, {}))
        if m.group(2) in ("RSA", "ECDSA"):
            out.append((m.group(2), {}))
    for key, alg in (("AES_256_GCM", "AES-256-GCM"), ("AES_128_GCM", "AES-128-GCM"), ("CHACHA20_POLY1305", "ChaCha20-Poly1305"), ("AES_256_CCM", "AES-256-CCM"), ("AES_128_CCM", "AES-128-CCM"), ("AES_256_CBC", "AES-256-CBC"),
                     ("AES_128_CBC", "AES-128-CBC"), ("3DES_EDE_CBC", "3DES-CBC"), ("RC4_128", "RC4"), ("DES_CBC", "DES-CBC"), ("CAMELLIA_256_CBC", "Camellia-256-CBC"), ("CAMELLIA_128_CBC", "Camellia-128-CBC"), ("SEED_CBC", "SEED-CBC"), ("IDEA_CBC", "IDEA-CBC")):
        if key in body:
            out.append((alg, {}))
            break
    for key, alg in (("SHA384", "SHA-384"), ("SHA256", "SHA-256"), ("MD5", "MD5")):
        if body.endswith(key):
            out.append((alg, {}))
            break
    else:
        if body.endswith("_SHA"):
            out.append(("SHA-1", {}))
    return out


class _LiveBase(Adapter):
    categories = ["config-tls"]
    env = "wsl"
    accepts = ("config",)
    tags_required = ("nginx-live",)
    which = ""

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return ["python3", to_wsl_path(ROOT / "tools" / "tls_live.py"), self.which, to_wsl_path(input_path)]

    def detect_error(self, raw):
        try:
            return json.loads(raw.stdout).get("error")
        except Exception as e:
            return f"unparseable: {e}"


class SslyzeAdapter(_LiveBase):
    name = "sslyze"
    which = "sslyze"
    description = "sslyze 6 against a loopback nginx serving the input config (live lane)"
    homepage = "https://github.com/nabla-c0d3/sslyze"
    licence = "AGPL-3.0"

    def available(self):
        rc, out, err, *_ = exec_wsl(["/root/benchtools/venv/bin/sslyze", "--help"], 60)
        ok = "sslyze" in (out + err).lower()
        if ok:
            rc2, o2, e2, *_ = exec_wsl(["nginx", "-v"], 30)
            ok = "nginx" in (o2 + e2)
        return ok, "" if ok else "sslyze or nginx missing in WSL"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl(["/root/benchtools/venv/bin/pip", "show", "sslyze"], 60)
        m = re.search(r"Version:\s*(\S+)", out)
        return f"sslyze {m.group(1) if m else '?'}"

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        res = json.loads(raw.stdout)["result"] or {}
        seen = set()
        for sr in res.get("server_scan_results", []):
            for key, proto in PROTO_KEYS.items():
                att = (sr.get("scan_result") or {}).get(key) or {}
                acc = ((att.get("result") or {}).get("accepted_cipher_suites")) or []
                if acc:
                    out.protocols.append((proto, "enabled"))
                    out.findings.append(ToolFinding(name=proto, usage="config_enabled"))
                    if proto in WEAKP:
                        out.weaknesses.append(WEAKP[proto])
                    for a in acc:
                        nm = a["cipher_suite"]["name"]
                        for alg, params in iana_suite(nm):
                            if (alg, tuple(params.items())) not in seen:
                                seen.add((alg, tuple(params.items())))
                                out.findings.append(ToolFinding(name=alg, params=params, usage="config_enabled"))
                        if "RC4" in nm.upper() and "weak-cipher-rc4" not in out.weaknesses:
                            out.weaknesses.append("weak-cipher-rc4")
                        if "3DES" in nm.upper() and "weak-cipher-3des" not in out.weaknesses:
                            out.weaknesses.append("weak-cipher-3des")
        return out


class TestsslAdapter(_LiveBase):
    name = "testssl.sh"
    which = "testssl"
    description = "testssl.sh protocol and cipher scan against the loopback nginx (live lane)"
    homepage = "https://testssl.sh"
    licence = "GPL-2.0"

    def available(self):
        rc, out, err, *_ = exec_wsl(["bash", "-c", "/root/benchtools/testssl.sh/testssl.sh --version 2>&1 | head -5; which openssl nginx"], 60)
        ok = "testssl" in out.lower() and "nginx" in out
        return ok, "" if ok else "testssl.sh or nginx missing in WSL"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl(["bash", "-c", "cd /root/benchtools/testssl.sh && git log -1 --format=%h"], 60)
        return "testssl.sh git " + out.strip()

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        res = json.loads(raw.stdout)["result"] or []
        names = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLS-1.0", "TLS1_1": "TLS-1.1", "TLS1_2": "TLS-1.2", "TLS1_3": "TLS-1.3"}
        for e in res if isinstance(res, list) else res.get("scanResult", []):
            if isinstance(e, dict) and e.get("id") in names and str(e.get("finding", "")).lower().startswith("offered"):
                p = names[e["id"]]
                out.protocols.append((p, "enabled"))
                out.findings.append(ToolFinding(name=p, usage="config_enabled"))
                if p in WEAKP:
                    out.weaknesses.append(WEAKP[p])
            if isinstance(e, dict) and str(e.get("id", "")).startswith("cipher-") and e.get("finding"):
                m = re.search(r"\b(TLS_[A-Z0-9_]+)\b", e["finding"])
                if m:
                    for alg, params in iana_suite(m.group(1)):
                        out.findings.append(ToolFinding(name=alg, params=params, usage="config_enabled"))
        return out
