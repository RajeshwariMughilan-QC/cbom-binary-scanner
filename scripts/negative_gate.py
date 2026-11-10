"""Negative-control gate (dossier 0028): the scanner on every crypto-bench input that has no
cryptography must report nothing its ground truth does not list.

Each input of type `negative` in `crypto-bench/manifest.json` is scanned with
`cbom-scan --format internal`; every crypto component is compared with the input's ground
truth (`findings`: empty, or e.g. MD5 used as a cache key). A component whose every
occurrence is `runtime-provided` (the Go runtime's ChaCha8) is inventory of the runtime, not a
false finding, and is listed separately. Exit status 1 if any input has an unexpected component.

    python scripts/negative_gate.py                    # public split (the default while fixing)
    python scripts/negative_gate.py --split holdout    # once, after the fixes (dossier 0028)
    python scripts/negative_gate.py --split all --jobs 8 --out gate.md
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH = REPO_ROOT / "crypto-bench"


@dataclass
class Outcome:
    input_id: str
    unexpected: list[str] = field(default_factory=list)  # "name (method)"
    runtime: list[str] = field(default_factory=list)
    error: str = ""


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _expected(input_id: str, split: str) -> set[str]:
    path = BENCH / "ground_truth" / split / (input_id.replace("/", "__") + ".json")
    truth = json.loads(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for finding in truth.get("findings", []):
        names.update(_key(str(finding.get(k, ""))) for k in ("algorithm", "family"))
    return names - {""}


def _scanner() -> list[str]:
    exe = Path(sys.executable).parent / (
        "cbom-scan.exe" if sys.platform == "win32" else "cbom-scan"
    )
    return [str(exe)] if exe.exists() else [sys.executable, "-m", "cbom_binary_scanner"]


def scan_one(item: dict[str, str]) -> Outcome:
    outcome = Outcome(item["id"])
    command = [*_scanner(), str(BENCH / "inputs" / item["path"]), "--format", "internal", "-q"]
    done = subprocess.run(  # noqa: S603 — fixed argv, no shell
        command, capture_output=True, timeout=900, check=False
    )
    if done.returncode != 0:
        last = done.stderr.decode("utf-8", "replace").strip().splitlines()
        outcome.error = last[-1] if last else f"exit {done.returncode}"
        return outcome
    document = json.loads(done.stdout)
    expected = _expected(item["id"], item["split"])
    for component in document.get("components", []):
        name = str(component.get("name", ""))
        occurrences = component.get("occurrences", [])
        methods = ", ".join(sorted({str(o.get("method")) for o in occurrences}))[:160]
        label = f"{name} ({methods})"
        if occurrences and all(o.get("usage") == "runtime-provided" for o in occurrences):
            outcome.runtime.append(label)
        elif _key(name) not in expected:
            outcome.unexpected.append(label)
    return outcome


def negatives(split: str) -> list[dict[str, str]]:
    manifest = json.loads((BENCH / "manifest.json").read_text(encoding="utf-8"))
    return [
        i
        for i in manifest["inputs"]
        if i["type"] == "negative" and (split == "all" or i["split"] == split)
    ]


def report(outcomes: Iterable[Outcome]) -> tuple[str, int]:
    rows = sorted(outcomes, key=lambda o: o.input_id)
    bad = [o for o in rows if o.unexpected or o.error]
    runtime = [o for o in rows if o.runtime]
    lines = [
        f"inputs {len(rows)}; with an unexpected component {sum(bool(o.unexpected) for o in rows)};"
        f" errors {sum(bool(o.error) for o in rows)}; runtime-provided only {len(runtime)}",
        "",
    ]
    lines += [f"FAIL {o.input_id}: {o.error or '; '.join(o.unexpected)}" for o in bad]
    lines += [f"runtime {o.input_id}: {'; '.join(o.runtime)}" for o in runtime]
    return "\n".join(lines) + "\n", len(bad)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--split", choices=["public", "holdout", "all"], default="public")
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    items = negatives(args.split)
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        text, failures = report(pool.map(scan_one, items))
    print(text, end="")
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
