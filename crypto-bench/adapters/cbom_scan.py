"""cbom-scan (our scanner) - CycloneDX 1.7 CBOM output."""
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from .base import Adapter, RawResult, ROOT
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

REPO = ROOT.parent
PY = REPO / ".venv" / "Scripts" / "python.exe"
if not PY.exists():
    PY = REPO / ".venv" / "bin" / "python"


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

    def available(self):
        return (PY.exists(), "" if PY.exists() else f"{PY} not found")

    def _version_string(self):
        r = subprocess.run([str(PY), "-c", "import importlib.metadata as m;print(m.version('cbom-binary-scanner'))"], capture_output=True, text=True)
        git = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        return f"{r.stdout.strip()}+git.{git}"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [str(PY), "-m", "cbom_binary_scanner._internal.cli", "-q", "--format", "1.7",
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
        return out
