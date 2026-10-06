"""Shared plumbing for every generator: input emission, ground-truth writing, manifest parts, hashing.

A generator never runs a detection tool.  It writes (a) the input, (b) a ground-truth record derived from the
same template/recipe that produced the input, and (c) a manifest part naming the recipe and licences.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scorer.vocabulary import Vocabulary  # noqa: E402

VOCAB = Vocabulary()
INPUTS = Path(os.environ.get("BENCH_INPUTS", ROOT / "inputs"))
GT_DIR = Path(os.environ.get("BENCH_GT_DIR", ROOT / "ground_truth" / "public"))
PARTS_DIR = Path(os.environ.get("BENCH_PARTS_DIR", ROOT / "manifest_parts"))
SOURCE_DATE_EPOCH = "1700000000"           # 2023-11-14T22:13:20Z, used by every reproducible build


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_name(input_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "__", input_id)


def F(alg: str, usage: str = "called", evidence: str = "", category: str = "native-api",
      confidence: str = "certain", **params) -> Dict[str, Any]:
    """Build one ground-truth finding.  Family is resolved from the vocabulary so it can never disagree."""
    cs = VOCAB.resolve(alg, params)
    if not cs:
        raise ValueError(f"algorithm {alg!r} is not in the vocabulary")
    c = cs[0]
    d = {"algorithm": alg, "family": c.family, "usage": usage, "confidence": confidence,
         "evidence": evidence or "see derivation", "category": category}
    if params:
        d["params"] = params
    return d


class Emitter:
    """Collects the inputs of one generator module and writes ground truth + a manifest part."""

    def __init__(self, generator: str):
        self.generator = generator
        self.parts: List[Dict[str, Any]] = []
        self.ids: set = set()

    def emit(self, input_id: str, data, *, type: str, group: str, categories: List[str], findings: List[Dict[str, Any]],
             derivation: str, recipe: str, must_not_report: Iterable[str] = (), also_present: Iterable[str] = (),
             libraries: Iterable[Dict[str, str]] = (), arch: Optional[str] = None, stripped: Optional[bool] = None,
             tags: Iterable[str] = (), build: Optional[Dict[str, Any]] = None, negative: Optional[bool] = None,
             protocols: Iterable[Dict[str, str]] = (), weaknesses: Iterable[Dict[str, str]] = (),
             licences: Iterable[str] = (), reproducible: bool = True, repro_note: str = "") -> Path:
        assert input_id not in self.ids, f"duplicate input {input_id}"
        self.ids.add(input_id)
        dst = INPUTS / input_id
        dst.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, (bytes, bytearray)):
            dst.write_bytes(bytes(data))
        elif isinstance(data, str):
            dst.write_text(data, encoding="utf-8", newline="\n")
        else:
            shutil.copyfile(data, dst)
        digest = sha256_file(dst)
        if negative is None:
            negative = not findings
        must_not_report = sorted(set(must_not_report))
        if negative:
            assert must_not_report or not findings, f"{input_id}: negative input needs must_not_report decoys or be crypto-free"
        gt = {
            "input_id": input_id, "sha256": digest, "type": type, "split": "public", "group": group,
            "negative": bool(negative), "categories": sorted(set(categories)), "libraries": list(libraries),
            "derivation": derivation, "findings": findings, "must_not_report": must_not_report,
        }
        if also_present:
            gt["also_present"] = sorted(set(also_present))
        if arch is not None:
            gt["arch"] = arch
        if stripped is not None:
            gt["stripped"] = stripped
        if tags:
            gt["tags"] = sorted(set(tags))
        if build:
            gt["build"] = build
        if protocols:
            gt["protocols"] = list(protocols)
        if weaknesses:
            gt["weaknesses"] = list(weaknesses)
        GT_DIR.mkdir(parents=True, exist_ok=True)
        if "BENCH_GT_DIR" not in os.environ:
            (ROOT / "ground_truth" / "holdout" / (safe_name(input_id) + ".json")).unlink(missing_ok=True)
        (GT_DIR / (safe_name(input_id) + ".json")).write_text(json.dumps(gt, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        self.parts.append({"id": input_id, "path": input_id, "type": type, "group": group, "sha256": digest,
                           "size": dst.stat().st_size, "recipe": recipe, "licences": sorted(set(licences)),
                           "generator": self.generator, "reproducible": reproducible, "repro_note": repro_note})
        return dst

    def flush(self):
        PARTS_DIR.mkdir(parents=True, exist_ok=True)
        (PARTS_DIR / f"{self.generator}.json").write_text(json.dumps(self.parts, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def run(cmd, cwd=None, env=None, check=True, timeout=None, quiet=False) -> subprocess.CompletedProcess:
    e = dict(os.environ)
    e["SOURCE_DATE_EPOCH"] = SOURCE_DATE_EPOCH
    e["TZ"] = "UTC"
    e["LC_ALL"] = "C"
    if env:
        e.update(env)
    r = subprocess.run(cmd, cwd=cwd, env=e, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        sys.stderr.write(f"FAILED: {cmd}\n{r.stdout[-1500:]}\n{r.stderr[-2500:]}\n")
        raise RuntimeError(f"command failed ({r.returncode}): {cmd if isinstance(cmd, str) else ' '.join(cmd)}")
    return r
