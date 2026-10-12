"""cbom-scan (our scanner) - CycloneDX 1.7 CBOM output."""
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from .base import Adapter, RawResult, ROOT
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

MAIN_REPO = ROOT.parent


def scanner_repo() -> Path:
    """checkout of the scanner under test: CBOM_SCAN_REPO (set by `runner.py benchmark --cbom-scan-path/--scanner-ref`) or this repository"""
    return Path(os.environ.get("CBOM_SCAN_REPO", MAIN_REPO))


def scanner_python() -> Path:
    for base in (scanner_repo(), MAIN_REPO):
        for rel in (".venv/Scripts/python.exe", ".venv/bin/python"):
            if (base / rel).exists():
                return base / rel
    return Path("python")


SCANNER_PATHS = ["src", "pyproject.toml"]   # what decides the scanner's behaviour


def git_state(repo: Path) -> str:
    """Identity of the scanner *code*: the git tree hash of src/ (plus pyproject.toml), and +dirty when either
    has uncommitted changes. Deliberately not the commit sha: a commit that only touches the benchmark, docs or
    the README must not invalidate every cached cbom-scan result."""
    def rev(spec: str) -> str:
        return subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", spec], capture_output=True, text=True).stdout.strip()
    tree = rev("HEAD:src") or "nogit"
    proj = rev("HEAD:pyproject.toml")
    st = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no", "--", *SCANNER_PATHS],
                        capture_output=True, text=True).stdout.strip()
    return f"src.{tree}" + (f".{proj}" if proj else "") + ("+dirty" if st else "")


def _props(comp: Dict[str, Any]) -> Dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", []) if "name" in p}


class CbomScanAdapter(Adapter):
    name = "cbom-scan"
    categories = ["native-constants", "native-symbols", "native-api", "native-library-content", "jvm-api", "android-api", "android-native",
                  "dotnet-api", "python-api", "config-tls", "config-ssh", "keystore", "certs", "ssh-keys", "containers", "library-version"]
    env = "windows"
    description = "CycloneDX CBOM scanner for binaries, archives, packages and configs (this repository)"
    homepage = "internal: E:/QClairVoyance/binary_analyzer"
    licence = "internal"

    def env_vars(self):
        src = scanner_repo() / "src"
        return {"PYTHONPATH": str(src)} if os.environ.get("CBOM_SCAN_REPO") and src.exists() else {}

    def available(self):
        py = scanner_python()
        return (py.exists() or str(py) == "python", "" if py.exists() else f"{py} not found")

    def _version_string(self):
        r = subprocess.run([str(scanner_python()), "-c", "import importlib.metadata as m;print(m.version('cbom-binary-scanner'))"], capture_output=True, text=True, env={**os.environ, **self.env_vars()})
        return f"{r.stdout.strip()}+git.{git_state(scanner_repo())} ({scanner_repo().name})"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [str(scanner_python()), "-m", "cbom_binary_scanner._internal.cli", "-q", "--format", "1.7",
                "--serial-number", "00000000-0000-0000-0000-000000000000", "--timestamp", "2023-11-14T22:13:20Z", str(input_path)]

    def detect_error(self, raw: RawResult) -> Optional[str]:
        if raw.exit_code != 0:
            return f"exit {raw.exit_code}: {raw.stderr.strip()[-300:]}"
        try:
            json.loads(raw.stdout)
        except Exception as e:
            return f"unparseable output: {e}"
        return None

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok or not raw.stdout.strip():
            return out
        doc = json.loads(raw.stdout)
        for comp in doc.get("components", []):
            cp = comp.get("cryptoProperties") or {}
            at = cp.get("assetType")
            props = _props(comp)
            if at is None:
                if comp.get("name") and comp.get("type") == "library":
                    out.libraries.append((comp["name"], comp.get("version")))
                continue
            if at == "algorithm":
                ap = cp.get("algorithmProperties", {})
                params: Dict[str, Any] = {}
                psi = ap.get("parameterSetIdentifier")
                if psi and str(psi).isdigit():
                    params["key_bits"] = int(psi)
                for src, dst in (("mode", "mode"), ("curve", "curve"), ("padding", "padding")):
                    if ap.get(src):
                        params[dst] = ap[src]
                name = comp.get("name") or ap.get("algorithmFamily") or ""
                if not vocab.resolve(name) and ap.get("algorithmFamily"):
                    name = ap["algorithmFamily"]
                out.findings.append(ToolFinding(name=name, params=params, confidence=props.get("cbom:confidence")))
            elif at == "certificate":
                sig = props.get("cbom:certificate_signature_algorithm")
                if sig:
                    out.findings.append(ToolFinding(name=sig))
                ka = props.get("cbom:certificate_key_algorithm")
                kb = props.get("cbom:certificate_key_size_bits")
                if ka:
                    p = {"key_bits": int(kb)} if kb and kb.isdigit() else {}
                    if props.get("cbom:certificate_curve"):
                        p["curve"] = props["cbom:certificate_curve"]
                    out.findings.append(ToolFinding(name=ka, params=p))
            elif at == "protocol":
                pp = cp.get("protocolProperties", {})
                t, v = pp.get("type", ""), pp.get("version", "")
                if t:
                    nm = f"{t.upper()}-{v}" if v else t.upper()
                    out.protocols.append((nm, "enabled"))
                    out.findings.append(ToolFinding(name=nm))
            elif at == "related-crypto-material":
                rp = cp.get("relatedCryptoMaterialProperties", {})
                alg = props.get("cbom:algorithm") or comp.get("name")
                if alg:
                    p = {"key_bits": int(rp["size"])} if str(rp.get("size", "")).isdigit() else {}
                    out.findings.append(ToolFinding(name=alg, params=p))
            for w in weakness_ids(props.get("cbom:protocol_weaknesses", "")):
                if w not in out.weaknesses:
                    out.weaknesses.append(w)
        return out


_PROTO_WEAK = {"SSLV3": "sslv3-enabled", "TLSV1.0": "tls-1.0-enabled", "TLSV1": "tls-1.0-enabled", "TLSV1.1": "tls-1.1-enabled"}


def weakness_ids(value: str) -> List[str]:
    """The scanner's `cbom:protocol_weaknesses` items (`kind:name (reason)`, separated by `;` or newlines) as benchmark
    weakness ids. Only items the scanner itself flagged are translated; nothing is inferred from other fields.
    SSH names go through the same table the ssh-audit adapter uses, so both tools are judged alike."""
    from .sshnames import ssh_to_vocab
    out: List[str] = []
    for item in re.split(r";\s*|\n", value or ""):
        m = re.match(r"\s*([a-z-]+):(\S+)", item)
        if not m:
            continue
        kind, name = m.group(1), m.group(2)
        if kind in ("ssh-enc", "ssh-kex", "ssh-mac", "ssh-key"):
            r = ssh_to_vocab(name)
            if r and r[2]:
                out.append(r[2])
        elif kind == "protocol" and name.upper() in _PROTO_WEAK:
            out.append(_PROTO_WEAK[name.upper()])
        elif kind == "cipher":
            u = name.upper()
            if "RC4" in u:
                out.append("weak-cipher-rc4")
            if "DES-CBC3" in u or "3DES" in u or "DES-EDE" in u:
                out.append("weak-cipher-3des")
            elif re.search(r"(^|-)DES-CBC-", u + "-"):
                out.append("weak-cipher-des")
            if "NULL" in u:
                out.append("weak-cipher-null")
            if u.startswith("EXP"):
                out.append("weak-cipher-export")
        elif kind == "ssh-private-key" and name == "unencrypted":
            out.append("private-key-unencrypted")
    return out
