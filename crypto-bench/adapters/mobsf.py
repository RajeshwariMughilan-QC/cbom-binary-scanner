"""MobSF (Mobile Security Framework): needs its Django server, a database, Docker or a long Python install; not runnable in this environment.

The adapter exists so the benchmark lists the tool honestly.  `available()` returns False with the reason; it never fabricates output.
To enable: run MobSF (docker run -p 8000:8000 opensecurity/mobile-security-framework-mobsf), export MOBSF_URL and MOBSF_API_KEY; `run()` then
uploads the APK to /api/v1/upload, triggers /api/v1/scan and reads /api/v1/report_json, mapping `code_analysis` rules that name an algorithm
(android_md5, android_sha1, android_aes_ecb, android_hardcoded...) through the vocabulary."""
import json
import os
import re
import urllib.request
from pathlib import Path
from typing import List

from .base import Adapter, RawResult
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

RULE_WORDS = [("md5", "MD5"), ("sha1", "SHA-1"), ("aes_ecb", "AES-ECB"), ("aes_cbc", "AES-CBC"), ("des", "DES"), ("rc4", "RC4"), ("rsa", "RSA"), ("weak_hash", "MD5"), ("random", "SecureRandom")]


class MobsfAdapter(Adapter):
    name = "mobsf"
    categories = ["android-api", "android-native"]
    env = "windows"
    accepts = ("android",)
    description = "MobSF static analysis of APKs via its REST API (requires a running MobSF server)"
    homepage = "https://github.com/MobSF/Mobile-Security-Framework-MobSF"
    licence = "GPL-3.0"

    def _url(self):
        return os.environ.get("MOBSF_URL", "").rstrip("/")

    def available(self):
        if not self._url() or not os.environ.get("MOBSF_API_KEY"):
            return False, "no MobSF server: set MOBSF_URL and MOBSF_API_KEY (docker run -p 8000:8000 opensecurity/mobile-security-framework-mobsf); Docker engine is not running on this host"
        try:
            urllib.request.urlopen(self._url() + "/api/v1/", timeout=5)
            return True, ""
        except Exception as e:
            return False, f"MobSF at {self._url()} unreachable: {e}"

    def _version_string(self):
        return "MobSF (server at " + self._url() + ")"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        import sys
        return [sys.executable, str(Path(__file__).resolve().parent.parent / "tools" / "mobsf_client.py"), self._url(), os.environ.get("MOBSF_API_KEY", ""), str(input_path)]

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        rep = json.loads(raw.stdout)
        for rule, info in (rep.get("code_analysis") or {}).items():
            for word, name in RULE_WORDS:
                if word in rule.lower():
                    out.findings.append(ToolFinding(name=name, evidence=rule))
        return out
