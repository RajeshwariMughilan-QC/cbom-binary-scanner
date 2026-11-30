"""Helpers shared by the script-language generators (PHP, Ruby): snippet tables, program grouping, evidence lines,
and running commands in a Docker image with the work folder mounted at /w.

A snippet is the code that really calls a primitive plus the findings that call implies (DECISIONS D1); a program is
a few snippets; every program is executed in its language's container before it is emitted."""
import json
import subprocess
from pathlib import Path
from typing import Dict, List

from core import F, VOCAB


class Snippets:
    def __init__(self):
        self.sn: Dict[str, dict] = {}

    def add(self, key, libs, code, gt, needle):
        """libs: import keys; gt: [(algorithm, params)]; needle: text on the evidence line"""
        assert key not in self.sn, key
        self.sn[key] = dict(libs=list(libs), code=code, gt=gt, needle=needle)

    def __getitem__(self, k):
        return self.sn[k]

    def programs(self, sizes=(1, 2, 1, 3)) -> List[List[str]]:
        keys, progs, i = sorted(self.sn), [], 0
        while i < len(keys):
            n = sizes[len(progs) % len(sizes)]
            progs.append(keys[i:i + n])
            i += n
        return progs

    def libs_of(self, keys):
        out = []
        for k in keys:
            for lib in self.sn[k]["libs"]:
                if lib not in out:
                    out.append(lib)
        return out

    def findings(self, keys, src, fname, category):
        out, seen = [], set()
        for k in keys:
            for alg, params in self.sn[k]["gt"]:
                key = (alg, json.dumps(params, sort_keys=True))
                if key not in seen:
                    seen.add(key)
                    out.append(F(alg, "called", f"{fname}:{line_of(src, self.sn[k]['needle'])}: {self.sn[k]['needle']}", category, **params))
        return out


def line_of(src, needle):
    for cand in (needle, needle.replace("'", '"'), needle.replace('"', "'")):
        for i, l in enumerate(src.splitlines(), 1):
            if cand in l:
                return i
    raise ValueError(f"evidence {needle!r} not in source")


def findings_from(table, src, fname, category):
    """table: [(algorithm, params, needle-or-evidence)]; a needle found in src becomes `fname:line: needle`"""
    out, seen = [], set()
    for alg, params, needle in table:
        key = (alg, json.dumps(params, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        try:
            ev = f"{fname}:{line_of(src, needle)}: {needle}"
        except ValueError:
            ev = needle
        out.append(F(alg, "called", ev, category, **params))
    return out


def docker(work: Path, img: str, cmd: str, timeout=1800, check=True, env=None):
    argv = ["docker", "run", "--rm", "-v", f"{work}:/w", "-w", "/w"]
    for k, v in (env or {}).items():
        argv += ["-e", f"{k}={v}"]
    argv += [img, "sh", "-c", cmd]
    r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"docker {img} failed ({r.returncode}): {cmd}\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
    return r


def present(families):
    """`also_present` entries for whole families: every vocabulary algorithm whose family is listed.

    A family name alone is not enough: `ChaCha` resolves to the algorithm ChaCha20 (so it would not cover
    ChaCha20-Poly1305) and `EC-curve`, `RNG`, `Protocol` are not vocabulary names at all."""
    fam = set(families)
    out = {r["algorithm"] for r in VOCAB.records.values() if r.get("family") in fam}
    out |= {f for f in fam if VOCAB.resolve(f) and f not in {r.get("family") for r in VOCAB.records.values()}}
    return sorted(out)
