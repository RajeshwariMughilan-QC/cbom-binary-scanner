"""cve-bin-tool (Intel): used only for its product/version detection (checkers), not for CVE matching (spec section 1 non-goal).
It refuses to run without a database file; tools/install_cvebin.sh builds a minimal one.  If that database is absent, the adapter
reports itself unavailable with the reason."""
import csv
import io
import json
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, to_wsl_path, exec_wsl
from scorer.matcher import ToolOutput
from scorer.vocabulary import Vocabulary

BIN = "/root/benchtools/venv/bin/cve-bin-tool"


class CveBinToolAdapter(Adapter):
    name = "cve-bin-tool"
    categories = ["library-version"]
    reports_algorithms = False
    env = "wsl"
    accepts = ("native-elf", "small-app", "negative", "container", "firmware")
    max_bytes = 64 * 1024 * 1024
    description = "cve-bin-tool product/version detection from binaries"
    homepage = "https://github.com/intel/cve-bin-tool"
    licence = "GPL-3.0"

    def available(self):
        from .base import ROOT
        rc, out, err, *_ = exec_wsl(["python3", to_wsl_path(ROOT / "tools" / "cvedb_count.py")], 60)
        n = int(out.split("ENTRIES")[-1].split()[0]) if "ENTRIES" in out else -1
        ok = n > 0
        return ok, "" if ok else "cve-bin-tool refuses to run with an empty CVE database (EmptyCache) and building one needs the multi-GB NVD download; it offers no product-detection-only mode"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl([BIN, "--version"], 60)
        return "cve-bin-tool " + (out + err).strip().split()[-1] if (out + err).strip() else "cve-bin-tool ?"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return ["bash", "-c", f"cd /tmp && {BIN} --offline -u never -f csv -q '{to_wsl_path(input_path)}' 2>/dev/null"]

    def detect_error(self, raw):
        return None if raw.exit_code in (0, 1, 2) else f"exit {raw.exit_code}"

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        seen = set()
        for row in csv.DictReader(io.StringIO(raw.stdout)):
            prod, ver = row.get("product"), row.get("version")
            if prod and (prod, ver) not in seen:
                seen.add((prod, ver))
                out.libraries.append((prod, ver))
        return out
