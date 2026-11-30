"""QDrishti `binary-scan` (QuantShield-Code-Scanner, qdrishti/scanner/binary_scan).

Scope, from its module docstrings: JVM bytecode (jar/war/ear/class), .NET TypeRefs, Go buildinfo
dependencies, native ELF/PE/Mach-O presence (linked library names, symbol prefixes, constant
fingerprints), container images, nupkg/appx/deb/rpm/iso/tar packages. No certs, keystores, configs,
Python or Android lenses of its own.

Repo location: QDRISHTI_REPO (default E:/QClairVoyance/QuantShield-Code-Scanner).
"""
import json
import os
from pathlib import Path
from typing import List, Optional

from .base import Adapter, RawResult
from .cbom_common import read_cbom
from scorer.matcher import ToolOutput
from scorer.vocabulary import Vocabulary

RUNNER = Path(__file__).with_name("qdrishti_binary_run.py")


def qdrishti_repo() -> Path:
    return Path(os.environ.get("QDRISHTI_REPO", "E:/QClairVoyance/QuantShield-Code-Scanner"))


class QdrishtiBinaryAdapter(Adapter):
    name = "qdrishti-binary"
    categories = ["native-constants", "native-symbols", "native-api", "jvm-api", "dotnet-api", "containers", "library-version"]
    env = "windows"
    description = "QDrishti binary-scan lens (scan_any -> EnhancedCBOMGenerator)"
    homepage = "internal: QuantShield-Code-Scanner/qdrishti/scanner/binary_scan"
    licence = "internal"

    def available(self):
        ok = (qdrishti_repo() / "qdrishti" / "scanner" / "binary_scan").is_dir()
        return ok, "" if ok else f"{qdrishti_repo()} has no qdrishti/scanner/binary_scan (set QDRISHTI_REPO)"

    def _version_string(self):
        import subprocess
        sha = subprocess.run(["git", "-C", str(qdrishti_repo()), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        return f"qdrishti-binary-scan@{sha or 'nogit'}"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return ["python", str(RUNNER), str(qdrishti_repo()), str(input_path)]

    def detect_error(self, raw: RawResult) -> Optional[str]:
        if raw.exit_code != 0:
            return f"exit {raw.exit_code}: {raw.stderr.strip()[-300:]}"
        try:
            json.loads(raw.stdout)
        except Exception as e:
            return f"unparseable output: {e}"
        return None

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        if not raw.ok or not raw.stdout.strip():
            return ToolOutput()
        doc = json.loads(raw.stdout)
        out = read_cbom(doc, extra_params=qdrishti_params)
        for comp in doc.get("components") or []:
            if comp.get("type") == "library" and comp.get("name"):
                out.libraries.append((comp["name"], comp.get("version")))
        return out


def qdrishti_params(comp) -> dict:
    """QDrishti writes key size, hash, mode and padding as properties as well as (sometimes) in algorithmProperties."""
    props = {p.get("name"): p.get("value") for p in comp.get("properties") or []}
    out = {}
    ks = str(props.get("key_size") or "")
    if ks.isdigit():
        out["key_bits"] = int(ks)
    for name, key in (("cbom:crypto:hashFunction", "hash"), ("cbom:crypto:mode", "mode"), ("cbom:crypto:padding", "padding"), ("cbom:crypto:curve", "curve")):
        if props.get(name):
            out[key] = props[name]
    return out
