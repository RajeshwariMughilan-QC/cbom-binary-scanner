"""Library code linked into each static native program, from its GNU ld map (DECISIONS D19).

Run in WSL after `programs.py programs`. Reads no ground truth or tool output.

    python3 tools/gt_linkfacts.py [--out build/gt_linkfacts.json]

For each program: the archive members linked in, each traced to the source
files with the same stem in the library's pinned tarball ($BSRC).
tools/gt_check.py maps those paths to algorithm families.
"""
import argparse
import json
import os
import re
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BAPPS = Path(os.environ.get("BAPPS", "/root/bapps"))
BSRC = Path(os.environ.get("BSRC", "/root/bsrc"))
sys.path[:0] = [str(ROOT / "generators" / "native")]
MEMBER = re.compile(r"(/\S+?\.a)\(([^)\s]+)\)")
SOURCE = re.compile(r"\.(c|cc|cpp|S|s|asm|pl|c\.in)$")      # .pl: OpenSSL perlasm generators; .c.in: OpenSSL source templates


def stem(member):
    """build-system object name -> source stem"""
    s = re.sub(r"\.o(bj)?$", "", member)
    s = re.sub(r"\.(c|cc|cpp|S|s)$", "", s)
    s = re.sub(r"^.*?(-lib-|-shlib-|-dso-|_la-)", "", s)
    return s


_src = {}


def source_index(libdir):
    """{stem: [source paths]} of the library's pinned tarball"""
    if libdir not in _src:
        from libs import LOCK
        fn = BSRC / LOCK[libdir]["file"]
        names = zipfile.ZipFile(fn).namelist() if fn.suffix == ".zip" else tarfile.open(fn).getnames()
        idx = {}
        for n in names:
            if SOURCE.search(n):
                p = n.split("/", 1)[1] if "/" in n else n
                idx.setdefault(SOURCE.sub("", Path(p).name), []).append(p)
        _src[libdir] = idx
    return _src[libdir]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "build" / "gt_linkfacts.json"))
    a = ap.parse_args()
    out = {}
    for m in sorted((BAPPS / "out").glob("*/*/*.static.*.map")):
        libdir, variant = m.parent.parent.name, m.parent.name
        name = m.name[:-4]
        members = sorted({(Path(ar).name, mem) for ar, mem in MEMBER.findall(m.read_text(errors="replace")) if f"/{libdir}/" in ar})
        idx = source_index(libdir)
        rows = [{"archive": ar, "member": mem, "sources": idx.get(stem(mem), [])} for ar, mem in members]
        # programs are named with "__" in the build tree and "+" in inputs/
        for strip in ("stripped", "unstripped"):
            iid = f"native/apps/{libdir}/{variant}/{re.sub(r'\.static\.(un)?stripped$', '', name).replace('__lo-', '@LO@').replace('__', '+').replace('@LO@', '__lo-')}.static.{strip}"
            out[iid] = rows
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, sort_keys=True))
    unresolved = sum(1 for r in out.values() for x in r if not x["sources"])
    print(f"{len(out)} static programs, {sum(len(r) for r in out.values())} member rows, {unresolved} without a source file -> {a.out}")


if __name__ == "__main__":
    main()
