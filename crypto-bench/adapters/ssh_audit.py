"""ssh-audit (jtesta) against a live sshd started from the sshd_config input (tools/ssh_live.py, WSL)."""
import json
import re
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, ROOT, to_wsl_path, exec_wsl
from .sshnames import ssh_to_vocab
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary


class SshAuditAdapter(Adapter):
    name = "ssh-audit"
    categories = ["config-ssh"]
    env = "wsl"
    accepts = ("config",)
    tags_required = ("sshd",)
    description = "ssh-audit run against a loopback sshd started with the input's sshd_config (live lane)"
    homepage = "https://github.com/jtesta/ssh-audit"
    licence = "MIT"

    def available(self):
        rc, out, err, *_ = exec_wsl(["/root/benchtools/venv/bin/ssh-audit", "-h"], 30)
        ok = "ssh-audit" in (out + err)
        if ok:
            rc2, o2, e2, *_ = exec_wsl(["/usr/sbin/sshd", "-V"], 30)
            ok = "OpenSSH" in (o2 + e2)
        return ok, "" if ok else "ssh-audit or sshd missing in WSL"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl(["/root/benchtools/venv/bin/pip", "show", "ssh-audit"], 60)
        m = re.search(r"Version:\s*(\S+)", out)
        return f"ssh-audit {m.group(1) if m else '?'} + OpenSSH sshd"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return ["python3", to_wsl_path(ROOT / "tools" / "ssh_live.py"), to_wsl_path(input_path)]

    def detect_error(self, raw):
        try:
            d = json.loads(raw.stdout)
        except Exception as e:
            return f"unparseable: {e}"
        return d.get("error")

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        d = json.loads(raw.stdout)["audit"] or {}
        seen = set()
        for sect in ("enc", "mac", "kex", "key"):
            for e in d.get(sect, []):
                alg = e["algorithm"]
                r = ssh_to_vocab(alg)
                if not r:
                    continue
                name, params, w = r
                if (name, json.dumps(params, sort_keys=True)) not in seen:
                    seen.add((name, json.dumps(params, sort_keys=True)))
                    out.findings.append(ToolFinding(name=name, params=params, usage="config_enabled"))
                notes = e.get("notes", {})
                if w and (notes.get("fail") or notes.get("warn")) and w not in out.weaknesses:
                    out.weaknesses.append(w)
        out.protocols.append(("SSH-2", "enabled"))
        out.findings.append(ToolFinding(name="SSH-2", usage="config_enabled"))
        return out
