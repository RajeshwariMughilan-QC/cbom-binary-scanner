"""Collect facts about native program files for tools/gt_check.py (DECISIONS D16/D17).

Run in WSL (needs gcc, nm, readelf, library builds in $BLIBS, sources in
$BAPPS). Reads no ground truth and no tool output.

    python3 tools/gt_facts.py [--out build/gt_facts.json]

Per library build: `symbols`, every global symbol its archives define.
Per program:
  needed   DT_NEEDED libraries
  imports  undefined dynamic symbols
  defined  (unstripped only) defined symbols the library also defines
  members  archive members whose functions are all present
  src      identifiers in each `run_<snippet>`, preamble helper and linked-only
           sink, from the preprocessed source
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLIBS = Path(os.environ.get("BLIBS", "/root/blibs"))
BAPPS = Path(os.environ.get("BAPPS", "/root/bapps"))
sys.path[:0] = [str(ROOT / "generators" / "native"), str(ROOT / "generators"), str(ROOT)]
IDENT = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw).stdout


def needed(f):
    return [l.split("[", 1)[1].rstrip("]") for l in sh(["readelf", "-d", str(f)]).splitlines() if "(NEEDED)" in l]


def dyn_undefined(f):
    return sorted({l.split()[-1].split("@")[0] for l in sh(["nm", "-D", "--undefined-only", str(f)]).splitlines() if l.strip()})


def defined_syms(f):
    return {p[2] for p in (l.split() for l in sh(["nm", "--defined-only", str(f)]).splitlines()) if len(p) == 3}


_lib = {}


def library(libdir, variant):
    """(all global symbols the archives define, {member: defined global functions})"""
    key = (libdir, variant)
    if key not in _lib:
        syms, mem = set(), {}
        for a in sorted((BLIBS / libdir / variant / "lib").glob("lib*.a")):
            cur = None
            for l in sh(["nm", "--defined-only", "-g", str(a)]).splitlines():
                if l.endswith(":") and not l.startswith(" "):
                    cur = f"{a.name}({l[:-1]})"
                    mem.setdefault(cur, set())
                    continue
                p = l.split()
                if cur and len(p) == 3:
                    syms.add(p[2])
                    if p[1] in "TW":
                        mem[cur].add(p[2])
        _lib[key] = (syms, mem)
    return _lib[key]


def functions(text):
    """{name: body} of the top-level functions in preprocessed C"""
    out, i = {}, 0
    for m in re.finditer(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;{]*\)\s*\{", text, re.M):
        if m.start() < i:
            continue
        depth, j = 0, m.end() - 1
        while j < len(text):
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
            if depth == 0:
                break
        out[m.group(1)] = text[m.start():j]
        i = j
    return out


_src = {}


def source_facts(libdir, variant, fname):
    """identifiers of each function of the program's preprocessed generated source"""
    from programs import FAMILIES, registry, V
    stem = fname.rsplit(".", 2)[0]
    key = (libdir, variant, stem)
    if key in _src:
        return _src[key]
    cands = sorted((BAPPS / "out" / libdir / variant).glob(stem.replace("+", "__") + ".*.c"))
    if not cands:
        _src[key] = None
        return None
    reg = registry(FAMILIES[libdir][0])
    prefix = BLIBS / libdir / variant
    inc = [f"-I{prefix}/include"] + ([f"-I{prefix}/include/wolfssl"] if libdir.startswith("wolfssl") else [])
    v = V(variant)
    pp = subprocess.run(f"{v.CC} -E -P {' '.join(reg.defs)} {' '.join(inc)} {cands[0]}", shell=True, capture_output=True, text=True,
                        env=v.env(), executable="/bin/bash").stdout
    fn = functions(pp)
    main = fn.pop("main", "")
    sink = next((l for l in main.splitlines() if "linked_only_sink" in l and "=" in l), "")
    _src[key] = {"run": {k[4:]: sorted(set(IDENT.findall(b))) for k, b in fn.items() if k.startswith("run_")},
                 "helpers": {k: sorted(set(IDENT.findall(b))) for k, b in fn.items() if not k.startswith("run_")},
                 "sink": sorted(set(IDENT.findall(sink.split("=", 1)[1]))) if sink else []}
    return _src[key]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "build" / "gt_facts.json"))
    a = ap.parse_args()
    facts, libsyms = {}, {}
    base = ROOT / "inputs" / "native" / "apps"
    files = sorted(p for p in base.glob("*/*/*") if p.is_file())
    for i, f in enumerate(files):
        libdir, variant = f.parent.parent.name, f.parent.name
        iid = f"native/apps/{libdir}/{variant}/{f.name}"
        syms, mem = library(libdir, variant)
        libsyms.setdefault(f"{libdir}/{variant}", sorted(syms))
        d = {"needed": needed(f), "imports": dyn_undefined(f), "src": source_facts(libdir, variant, f.name)}
        if f.name.endswith(".unstripped"):
            dfn = defined_syms(f) & syms
            d["defined"] = sorted(dfn)
            d["members"] = sorted(k for k, fs in mem.items() if fs and fs <= dfn)
        facts[iid] = d
        if i % 250 == 0:
            print(f"{i}/{len(files)}", flush=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"programs": facts, "library_symbols": libsyms}, sort_keys=True))
    print(f"{len(facts)} programs -> {a.out}")


if __name__ == "__main__":
    main()
