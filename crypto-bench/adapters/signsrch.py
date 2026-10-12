"""signsrch (Luigi Auriemma) - built from source in WSL (github.com/shines77/signsrch, signsrch 0.1.7 + its signature DB)."""
import re
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, to_wsl_path, exec_wsl
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

TOOLS = "/root/benchtools/signsrch"
LINE = re.compile(r"^\s*([0-9a-fA-F]{8})\s+(\d+)\s+(.+?)\s*$")


# signsrch's own spellings of names the vocabulary knows (label conventions of its signature DB, not algorithm knowledge)
SPELLING = {"whirilpool": "Whirlpool", "gost": "GOST28147-89"}


def candidates(desc: str) -> List[str]:
    """spellings to try for one signature description, most specific first"""
    d = re.sub(r"\[[^\]]*\]", "", desc).strip()
    d = re.sub(r"_DS\b", "", d)                        # DB-entry suffix:  RIJNDAEL1_DS, TWOFISH1_DS
    d = re.sub(r"\bRaw(?=[A-Z])", "", d)               # RawDES -> DES
    d = re.sub(r"\b(constant|constants|table|tables|sbox|s-box|box|init|initialization|vector|polynomial|key|schedule|big endian|little endian|rcon|round|permutation|"
               r"first|second|third|\d+ bits?|bits?)\b", " ", d, flags=re.I)
    toks = [t for t in re.split(r"[\s,/()_:;]+", d) if t]
    out = []
    for i in range(len(toks), 0, -1):
        out.append("-".join(toks[:i]))
    out += toks
    # numbered DB entries (RIJNDAEL1, DES2, TEA1): the digit is an entry index, tried only after the literal token
    out += [re.sub(r"(?<=[A-Za-z]{3})\d$", "", t) for t in toks if re.search(r"[A-Za-z]{3}\d$", t)]
    out += [SPELLING[t.lower()] for t in toks + [re.sub(r"\d$", "", t) for t in toks] if t.lower() in SPELLING]
    return out


class SignsrchAdapter(Adapter):
    name = "signsrch"
    categories = ["native-constants"]
    env = "wsl"
    description = "signsrch: signature search for compression/crypto constants"
    homepage = "http://aluigi.org/mytoolz.htm#signsrch"
    licence = "GPL-2.0 (signsrch source); signature DB as distributed upstream"
    max_bytes = 64 * 1024 * 1024

    def available(self):
        rc, out, err, *_ = exec_wsl([f"{TOOLS}/signsrch", "-h"], 30)
        ok = "Signsrch" in (out + err)
        return ok, "" if ok else "signsrch not built in WSL (tools/install_linux_tools.sh)"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl([f"{TOOLS}/signsrch", "-h"], 30)
        m = re.search(r"Signsrch\s+([\d.]+)", out + err)
        return f"signsrch {m.group(1) if m else '?'} (shines77 mirror 66f0deb)"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [f"{TOOLS}/signsrch", "-s", f"{TOOLS}/signsrch.sig", "-e", to_wsl_path(input_path)]

    def detect_error(self, raw):
        if "open file" in raw.stdout and "Error" in raw.stdout:
            return "could not open input"
        return None

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        seen = set()
        for line in raw.stdout.splitlines():
            m = LINE.match(line)
            if not m:
                continue
            desc = m.group(3)
            if desc in seen:
                continue
            seen.add(desc)
            for c in candidates(desc):
                cs = vocab.resolve(c)
                if cs:
                    out.findings.append(ToolFinding(name=c, evidence=desc))
                    break
            else:
                out.findings.append(ToolFinding(name=desc, evidence=desc))     # vocabulary cannot place it -> unmapped
        return out
