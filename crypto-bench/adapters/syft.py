"""syft (Anchore) - software composition: reports library name/version, never algorithms."""
import json
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, to_wsl_path, exec_wsl
from scorer.matcher import ToolOutput
from scorer.vocabulary import Vocabulary

TOOLS = "/root/benchtools"


class SyftAdapter(Adapter):
    name = "syft"
    categories = ["library-version"]
    reports_algorithms = False
    env = "wsl"
    accepts = ("native-elf", "small-app", "container", "firmware", "jvm", "android", "python", "dotnet", "go", "rust")
    description = "Anchore syft SBOM generator (binary classifiers identify library name+version)"
    homepage = "https://github.com/anchore/syft"
    licence = "Apache-2.0"

    def available(self):
        rc, out, err, *_ = exec_wsl([f"{TOOLS}/bin/syft", "version"], 60)
        ok = rc == 0 and "syft" in out.lower()
        return ok, "" if ok else "syft not installed in WSL"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl([f"{TOOLS}/bin/syft", "version"], 60)
        for line in out.splitlines():
            if line.startswith("Version:"):
                return "syft " + line.split(":", 1)[1].strip()
        return "syft ?"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [f"{TOOLS}/bin/syft", "scan", f"file:{to_wsl_path(input_path)}", "-o", "json", "-q"]

    def detect_error(self, raw):
        if raw.exit_code != 0:
            return f"exit {raw.exit_code}: {raw.stderr.strip()[-200:]}"
        try:
            json.loads(raw.stdout)
        except Exception as e:
            return f"unparseable: {e}"

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        for a in json.loads(raw.stdout).get("artifacts", []):
            out.libraries.append((a.get("name", ""), a.get("version")))
        return out
