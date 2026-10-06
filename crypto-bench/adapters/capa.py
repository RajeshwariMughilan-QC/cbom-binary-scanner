"""capa (Mandiant FLARE) - runs in WSL; rule namespaces and names are mapped to the vocabulary."""
import json
import re
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, to_wsl_path, exec_wsl
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

TOOLS = "/root/benchtools"


class CapaAdapter(Adapter):
    name = "capa"
    categories = ["native-constants", "native-api"]
    env = "wsl"
    accepts = ("native-elf", "native-pe", "small-app", "go", "rust", "adversarial", "negative")
    max_bytes = 4 * 1024 * 1024        # vivisect analysis time grows steeply; larger inputs are recorded as skipped
    description = "Mandiant capa: capability rules over disassembly"
    homepage = "https://github.com/mandiant/capa"
    licence = "Apache-2.0"

    def available(self):
        rc, out, err, *_ = exec_wsl([f"{TOOLS}/venv/bin/capa", "--version"], 60)
        ok = rc == 0 and "capa" in (out + err)
        return ok, "" if ok else "capa not installed in WSL (tools/install_linux_tools.sh)"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl([f"{TOOLS}/venv/bin/capa", "--version"], 60)
        return (out + err).strip().splitlines()[0]

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [f"{TOOLS}/venv/bin/capa", "-j", "-q", "-r", f"{TOOLS}/capa-rules", to_wsl_path(input_path)]

    def detect_error(self, raw):
        if raw.exit_code != 0:
            return f"exit {raw.exit_code}: {(raw.stderr or raw.stdout)[-300:].strip()}"
        try:
            json.loads(raw.stdout[raw.stdout.index("{"):])
        except Exception as e:
            return f"unparseable output: {e}"
        return None

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        doc = json.loads(raw.stdout[raw.stdout.index("{"):])
        seen = set()
        for rname, rule in (doc.get("rules") or {}).items():
            meta = rule.get("meta", {})
            ns = meta.get("namespace", "") or ""
            low = rname.lower()
            relevant = ns.startswith("data-manipulation/encryption") or ns.startswith("data-manipulation/hashing") or \
                ns.startswith("data-manipulation/checksum") or ns.startswith("host-interaction/cryptography") or \
                any(k in low for k in ("random", "encrypt", "decrypt", "hash data", "signature", "crypto"))
            if not relevant:
                continue
            cands = []
            last = ns.rsplit("/", 1)[-1]
            if last and last not in ("encryption", "hashing", "checksum", "cryptography"):
                cands.append(last)
            m = re.search(r"(?:using|with|via)\s+([A-Za-z0-9_\-\.]+)", rname)
            if m:
                cands.append(m.group(1))
            hit = False
            for c in cands:
                cs = vocab.resolve(c)
                if cs and cs[0].kind == "crypto":
                    if cs[0].id not in seen:
                        seen.add(cs[0].id)
                        out.findings.append(ToolFinding(name=c, evidence=rname))
                    hit = True
                    break
            if not hit and cands:
                out.findings.append(ToolFinding(name=cands[-1], evidence=rname))   # reported, vocabulary cannot place it -> counted as unmapped
        return out
