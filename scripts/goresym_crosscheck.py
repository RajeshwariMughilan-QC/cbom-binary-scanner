"""Cross-check our Go readers against GoReSym.

Usage:
    python scripts/goresym_crosscheck.py --goresym <GoReSym exe> <binaries...>

GoReSym (Mandiant, MIT) is an independent Go symbol recovery tool. It runs
as a separate process. Build it from source at v3.4.1.

For each binary, compare against GoReSym's `-d -p` JSON:
- Functions: every function GoReSym finds must also be in ours. Ours may
  have more, because they include inlined functions.
- Go version, main module, dependencies: must match exactly.

Binaries GoReSym cannot read are skipped, not counted as failures.
Exit code is 1 if any binary fails.

Last run (2026-10-23): 35 binaries, Go 1.15-1.26, 9 architectures. All pass.
See dossier 0017.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from cbom_binary_scanner._internal.native.go_buildinfo import read_build_info
from cbom_binary_scanner._internal.native.go_pclntab import find_pclntab, iter_function_names


def _goresym(tool: Path, binary: Path) -> dict[str, Any] | None:
    run = subprocess.run(  # noqa: S603 - a tool path the operator names
        [str(tool), "-d", "-p", str(binary)], capture_output=True, check=False, timeout=600
    )
    try:
        report = json.loads(run.stdout.decode("utf-8", "replace") or "{}")
    except json.JSONDecodeError:
        return None
    return None if not report or "error" in report else report


def _check(tool: Path, binary: Path) -> bool | None:
    """True if ours agrees, False if not, None if GoReSym could not read it."""
    theirs = _goresym(tool, binary)
    if theirs is None:
        print(f"{binary.name}: GoReSym could not read it")
        return None
    data = binary.read_bytes()
    header = find_pclntab(data)
    ours = set(iter_function_names(data, header)) if header else set()
    recovered = {f["FullName"] for f in theirs["UserFunctions"] + theirs["StdFunctions"]}
    missing = sorted(recovered - ours)

    info = read_build_info(data)
    build = theirs.get("BuildInfo") or {}
    our_version = info.toolchain.removeprefix("go") if info and info.toolchain else ""
    our_main = info.main_module.path if info and info.main_module else ""
    our_deps = {(m.path, m.version) for m in (info.dependencies if info else ())}
    their_deps = {(d["Path"], d["Version"]) for d in build.get("Deps") or []}
    their_main = (build.get("Main") or {}).get("Path", "")

    problems = []
    if missing:
        problems.append(f"{len(missing)} functions missing, e.g. {missing[:3]}")
    if our_version != theirs["Version"]:
        problems.append(f"version {our_version!r} vs {theirs['Version']!r}")
    if our_main != their_main:
        problems.append(f"main module {our_main!r} vs {their_main!r}")
    if our_deps != their_deps:
        problems.append(f"dependencies {len(our_deps)} vs {len(their_deps)}")
    extra = len(ours - recovered)
    status = "; ".join(problems) or f"agrees ({len(recovered)} functions, +{extra} inlined)"
    print(f"{binary.name}: {status}")
    return not problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--goresym", type=Path, required=True, help="the GoReSym executable")
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args(argv)
    results = [_check(args.goresym, binary) for binary in args.binaries]
    failed = results.count(False)
    print(
        f"{results.count(True)} agree, {failed} disagree, "
        f"{results.count(None)} unreadable by GoReSym"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
