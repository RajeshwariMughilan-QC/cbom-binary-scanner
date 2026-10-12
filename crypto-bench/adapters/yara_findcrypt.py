"""YARA + findcrypt-yara rules (polymorf/findcrypt-yara).  yara-python in the Windows venv scans the file."""
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, ROOT
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

RULES = ROOT / "tools" / "bin" / "findcrypt3.rules"
HELPER = ROOT / "tools" / "yara_scan.py"
_SUFFIX = re.compile(r"[_\-](constants?|const|init(ial)?|iv|sbox|s_box|table|tables|poly|polynomial|char|long|int|le|be|bit|sigma|tau|big|little|ecb|"
                     r"decrypt|encrypt|dec|enc|inv|isbox|xtime|rcon|rc|fixed|k|h|keysched|schedule|\d+)$", re.I)


def clean(rule: str) -> List[str]:
    """candidate spellings for a findcrypt rule name, most specific first"""
    cands = [rule]
    base = rule
    while True:
        nb = _SUFFIX.sub("", base)
        if nb == base or not nb:
            break
        base = nb
        cands.append(base)
    toks = [t for t in re.split(r"[_\-]+", rule) if t]
    cands += ["-".join(toks[:i]) for i in range(len(toks) - 1, 0, -1)]
    cands += toks[1:]                                   # vendor-prefixed rules: OpenSSL_DSA -> DSA
    return cands


class YaraFindcryptAdapter(Adapter):
    name = "yara-findcrypt"
    categories = ["native-constants"]
    env = "windows"
    description = "YARA with the findcrypt-yara rule set (crypto constants)"
    homepage = "https://github.com/polymorf/findcrypt-yara"
    licence = "rules GPL-2.0 (Yara-Rules), YARA BSD-3-Clause"

    def available(self):
        if not RULES.exists():
            return False, f"{RULES} missing (tools/install_windows_tools.ps1 downloads it)"
        try:
            import yara  # noqa: F401
        except Exception as e:
            return False, f"yara-python not importable: {e}"
        return True, ""

    def _version_string(self):
        import yara
        return f"yara-python {yara.__version__}; findcrypt3.rules sha256:{hashlib.sha256(RULES.read_bytes()).hexdigest()[:12]}"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [sys.executable, str(HELPER), str(RULES), str(input_path)]

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        for rule in json.loads(raw.stdout or "[]"):
            for c in clean(rule):
                cs = vocab.resolve(c)
                if cs:
                    out.findings.append(ToolFinding(name=c, evidence=rule))
                    break
            else:
                out.findings.append(ToolFinding(name=rule, evidence=rule))   # vocabulary cannot place it -> counted as unmapped
        return out
