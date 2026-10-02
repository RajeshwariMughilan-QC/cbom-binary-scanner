"""Native recall against a reference inventory — the W1 gate of
`docs/plans/coverage-leadership-roadmap.md`.

`scripts/scorecard.py` deliberately reports a baseline diff rather than
recall, because no citable "what should be found" list existed. This script
adds one, explicitly labelled: `corpus/benchmark/native_reference.json`, a
blind manual inventory of the corpus artifacts made without access to the
scanner (see the file's `_about`). Only its `certain` findings are scored.

Names are compared after one documented normalization (`_canonical`), so a
score can always be traced to the rule that produced it:

- case and punctuation are ignored (`SHA-256` == `sha256`);
- key size is dropped from block-cipher/mode names (`aes-128-cbc` == `AES-CBC`),
  because the reference records the mode, not every key length;
- a few spelling equivalences in `_ALIASES` (3DES/DESede/TripleDES, …);
- a primitive-level constant counts for the variant it is the base of
  (`sha256-compression` -> SHA-256, never SHA-224);
- a cipher in a mode also proves the mode (`aes-xts` counts for XTS), and the
  reference's long spellings map to the short ones (`KBKDF (SP800-108)` ->
  kbkdf). A family name is never aliased to a member (`gost` is not
  GOST 28147-89).

    python scripts/reference_recall.py              # totals + per artifact
    python scripts/reference_recall.py --misses     # also list what was missed
    python scripts/reference_recall.py --json out.json
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

import cbom_binary_scanner  # noqa: E402
from cbom_binary_scanner._internal.evidence import hypothesis_name  # noqa: E402

CORPUS_ROOT = REPO_ROOT / "corpus" / "build"
REFERENCE = REPO_ROOT / "corpus" / "benchmark" / "native_reference.json"

_ALIASES = {
    "desede": "3des",
    "tripledes": "3des",
    "tdes": "3des",
    "keccakf1600": "sha3",
    "sha3224": "sha3",
    "sha3256": "sha3",
    "sha3384": "sha3",
    "sha3512": "sha3",
    "shake128": "shake",  # a SHAKE output length is a member of SHAKE
    "shake256": "shake",
    "mlkem512": "mlkem",
    "mlkem768": "mlkem",
    "mlkem1024": "mlkem",
    "mldsa44": "mldsa",
    "mldsa65": "mldsa",
    "mldsa87": "mldsa",
    "curve25519": "x25519",
    "ghash": "gcm",
    "aesgcm": "gcm",
    "ecdhe": "ecdh",
    "ripemd": "ripemd160",
    "gost28147": "gost2814789",  # GOST 28147-89, registry spelling
    "sha256compression": "sha256",
    "sha512compression": "sha512",
    "chacha20poly1305": "chacha20poly1305",
    # the reference's long spellings of the same constructions
    "kbkdfsp800108": "kbkdf",
    "sskdfx963kdf": "sskdf",
    "pelicanmac": "pelican",
    "xcbcmac": "xcbc",
    "lmshss": "lms",
}
# A cipher in a mode proves the mode too: `aes-xts` is also an XTS finding.
_MODES = frozenset({"cbc", "ecb", "cfb", "ofb", "ctr", "gcm", "ccm", "xts", "ocb", "siv", "kw"})
_KEY_SIZE_IN_MODE = re.compile(r"^(aes|aria|camellia|sm4)(128|192|256)(.*)$")


def _canonical(name: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    match = _KEY_SIZE_IN_MODE.match(key)
    if match:
        key = match.group(1) + match.group(3)
    return _ALIASES.get(key, key)


def _scan_names(path: Path) -> set[str]:
    result = cbom_binary_scanner.scan(
        path,
        logger=logging.getLogger("reference_recall"),
        temp_dir_factory=tempfile.TemporaryDirectory,
    )
    names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    found = {_canonical(n) for n in names}
    found.update(n.rsplit("-", 1)[1] for n in names if "-" in n and n.rsplit("-", 1)[1] in _MODES)
    return found


def _is_stripped(rel_path: str) -> bool:
    return ".stripped." in rel_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--misses", action="store_true", help="list missed algorithms")
    parser.add_argument(
        "--extra",
        action="store_true",
        help="list names the reference does not hold at any confidence (a precision probe)",
    )
    parser.add_argument("--json", type=Path, help="write per-artifact results here")
    args = parser.parse_args(argv)

    reference = json.loads(REFERENCE.read_text(encoding="utf-8"))["artifacts"]
    if not CORPUS_ROOT.is_dir():
        print(f"no corpus at {CORPUS_ROOT} — run `make corpus` first", file=sys.stderr)
        return 2

    totals = {"unstripped": [0, 0], "stripped": [0, 0]}
    rows = {}
    for rel_path, entry in sorted(reference.items()):
        path = CORPUS_ROOT / rel_path
        if not path.is_file():
            print(f"  skipped (not built): {rel_path}")
            continue
        expected = {
            _canonical(f["algorithm"]) for f in entry["findings"] if f["confidence"] == "certain"
        }
        found = _scan_names(path)
        hit = expected & found
        bucket = totals["stripped" if _is_stripped(rel_path) else "unstripped"]
        bucket[0] += len(hit)
        bucket[1] += len(expected)
        rows[rel_path] = {"expected": sorted(expected), "missed": sorted(expected - found)}
        pct = 100 * len(hit) / len(expected) if expected else 100.0
        print(f"{rel_path:52} {len(hit):3}/{len(expected):<3} {pct:5.1f}%")
        if args.misses and expected - found:
            print("      missed:", ", ".join(sorted(expected - found)))
        if args.extra:
            anywhere = {_canonical(f["algorithm"]) for f in entry["findings"]}
            if found - anywhere:
                print("      not in reference:", ", ".join(sorted(found - anywhere)))

    for name, (found_count, total) in totals.items():
        if total:
            print(f"{name:>10}: {found_count}/{total} = {100 * found_count / total:.1f}%")
    if args.json:
        args.json.write_text(json.dumps({"totals": totals, "artifacts": rows}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
