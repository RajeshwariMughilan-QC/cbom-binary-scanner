"""Scan every file in a folder with both scanners; write two CSVs per file into a mirror folder.

    python crypto-bench/scan_folder.py <folder> [--out <folder>] [--jobs 4] [--ghidra 0|1] [--force]

For <folder>/a/b/app.jar it writes
    <out>/a/b/app.jar_ours.csv     bin-analyzer (our scanner, the qdrishti/bin-analyzer image)
    <out>/a/b/app.jar_qd.csv       QDrishti binary-scan
so 100 files give 200 CSVs.  <out> defaults to "<folder>_scan_csv" next to the folder.

Both CSVs have the same columns (ground_truth/schema.json $defs.csv_columns), one row per finding:
    "-"  = the field applies to this finding but the scanner did not report it
    "NA" = the field does not apply to this finding (e.g. `offset` for a Java class, `cert_issuer` for AES)
If a file is one of the benchmark inputs (same sha256 as an answer-key file), the rows are also marked against the
answer key (correct / missed / false-positive ...) and missed expected findings are added as rows; otherwise every
row's status is `found` (or `library`, `no-findings`, `scanner-error`, `scanner-timeout`).

Re-running skips files whose two CSVs already exist (use --force to redo them).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from adapters.bin_analyzer import BinAnalyzerAdapter  # noqa: E402
from adapters.qdrishti_binary import QdrishtiBinaryAdapter  # noqa: E402
from benchmark import TOOL_LIMITS  # noqa: E402
from scorer.csv_export import (COLUMNS, GroundTruthRecord, _algorithm_facts, _write, input_kind,  # noqa: E402
                               rows_for, rows_without_answer_key)
from scorer.matcher import Matcher  # noqa: E402
from scorer.scoring import load_ground_truth  # noqa: E402
from scorer.vocabulary import Vocabulary  # noqa: E402

SUFFIX = {"bin-analyzer": "_ours.csv", "qdrishti-binary": "_qd.csv"}
MANAGED_EXT = {".jar", ".war", ".ear", ".class", ".apk", ".aab", ".dex", ".pyc", ".py", ".js", ".mjs", ".ts", ".php", ".rb", ".nupkg"}
FILE_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".p12", ".pfx", ".jks", ".jceks", ".bks", ".keystore", ".p7b", ".p8", ".ppk", ".pub",
            ".gpg", ".asc", ".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".xml", ".properties", ".json", ".toml"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".xz", ".zst", ".bz2", ".7z", ".deb", ".rpm", ".iso", ".img", ".squashfs", ".whl", ".msi"}


def guess_kind(path: Path) -> str:
    """native / managed / file / mixed, for the NA-vs-"-" rule when there is no answer key"""
    ext = path.suffix.lower()
    if ext in MANAGED_EXT:
        return "managed"
    if ext in FILE_EXT or path.name in ("sshd_config", "ssh_config", "known_hosts", "authorized_keys"):
        return "file"
    if ext in ARCHIVE_EXT:
        return "mixed"
    try:
        head = path.open("rb").read(1 << 20)
    except OSError:
        return "mixed"
    if head[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):      # ELF, Mach-O
        return "native"
    if head[:4] == b"\xca\xfe\xba\xbe":            # Java class or Mach-O fat binary
        return "managed" if ext == ".class" else "native"
    if head[:2] == b"MZ":
        return "managed" if b"BSJB" in head else "native"    # BSJB = .NET metadata signature
    if head[:5] == b"-----" or head[:1] == b"0":
        return "file"
    return "mixed"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("folder")
    ap.add_argument("--out", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--ghidra", choices=["0", "1"], default=None, help="bin-analyzer Ghidra deep mode (default: the image's default, on)")
    ap.add_argument("--force", action="store_true", help="redo files whose CSVs already exist")
    a = ap.parse_args()
    src = Path(a.folder).resolve()
    if not src.is_dir():
        sys.exit(f"not a folder: {src}")
    out = Path(a.out).resolve() if a.out else src.parent / (src.name + "_scan_csv")
    if a.ghidra is not None:
        os.environ["BENCH_GHIDRA"] = a.ghidra

    scanners = [BinAnalyzerAdapter(), QdrishtiBinaryAdapter()]
    for s in scanners:
        ok, why = s.available()
        print(f"{s.name}: {'ready ' + s.version if ok else 'NOT AVAILABLE - ' + why}", flush=True)
        if not ok:
            sys.exit(f"{s.name} cannot run: {why}")

    files = sorted(p for p in src.rglob("*") if p.is_file())
    todo = [f for f in files if a.force or not all((out / f.relative_to(src)).with_name(f.name + sfx).exists() for sfx in SUFFIX.values())]
    print(f"{len(files)} files in {src}; {len(todo)} to scan; output {out}", flush=True)

    vocab = Vocabulary()
    matcher = Matcher(vocab)
    by_sha = {g.sha256: g for g in load_ground_truth(ROOT).values()}
    done = {"n": 0, "err": 0}
    t0 = time.time()

    def one(f: Path):
        rel = f.relative_to(src)
        digest = sha256(f)
        gt: GroundTruthRecord | None = by_sha.get(digest)
        kind = input_kind(gt) if gt else guess_kind(f)
        errs = 0
        with tempfile.TemporaryDirectory(prefix="scanfolder-") as wd:
            for s in scanners:
                raw = s.run(f, Path(wd) / s.name, timeout_s=TOOL_LIMITS.get(s.name, (s.default_timeout, 0))[0])
                if gt is not None:
                    rows = rows_for(gt, s.name, s, raw, matcher, vocab)[0]
                else:
                    rows = rows_without_answer_key(s.name, raw)
                for r in rows:
                    _algorithm_facts(r, vocab)
                errs += not raw.ok
                _write((out / rel).with_name(f.name + SUFFIX[s.name]), COLUMNS[s.name], rows, kind=kind)
        return rel, errs

    with cf.ThreadPoolExecutor(max(1, a.jobs)) as ex:
        for rel, errs in ex.map(one, todo):
            done["n"] += 1
            done["err"] += errs
            print(f"  [{done['n']}/{len(todo)}] {rel}{'  (scanner error, see the CSV)' if errs else ''}  {time.time() - t0:.0f}s", flush=True)
    print(f"done: {len(todo)} files -> {2 * len(todo)} CSVs in {out}; scanner errors {done['err']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
