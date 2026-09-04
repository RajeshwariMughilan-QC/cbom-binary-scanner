#!/usr/bin/env python3
"""Validates a built corpus: every manifest entry must exist on disk and hash
to the value recorded at build time. Run after `make corpus` / `make corpus-smoke`.

Exit codes: 0 = valid, 1 = missing/corrupt artifact, 2 = manifest not found
(corpus hasn't been built yet).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

CORPUS_ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = CORPUS_ROOT / "build"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_manifest(path: Path) -> dict[str, object]:
    if not path.exists():
        print(
            f"manifest not found: {path} — has the corpus been built? (make corpus)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    result: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="accept a manifest with a non-empty 'skipped' list (smoke-test runs)",
    )
    args = parser.parse_args()

    manifest = _load_manifest(BUILD_DIR / "manifest.json")
    built = manifest.get("built", [])
    skipped = manifest.get("skipped", [])
    assert isinstance(built, list)
    assert isinstance(skipped, list)

    if not built:
        print("manifest has zero built artifacts", file=sys.stderr)
        return 1

    errors: list[str] = []
    for entry in built:
        artifact_path = BUILD_DIR / entry["path"]
        if not artifact_path.exists():
            errors.append(f"missing on disk: {artifact_path}")
            continue
        actual_hash = _sha256(artifact_path)
        if actual_hash != entry["sha256"]:
            errors.append(
                f"hash mismatch: {artifact_path} "
                f"(manifest={entry['sha256'][:12]}... actual={actual_hash[:12]}...)"
            )

    kotlin_manifest_path = BUILD_DIR / "kotlin" / "manifest.json"
    if kotlin_manifest_path.exists():
        kotlin_manifest = _load_manifest(kotlin_manifest_path)
        for entry in kotlin_manifest.get("kotlin_fixtures", []):  # type: ignore[union-attr]
            jar_path = BUILD_DIR / entry["path"]
            if not jar_path.exists():
                errors.append(f"missing on disk: {jar_path}")
            elif _sha256(jar_path) != entry["sha256"]:
                errors.append(f"hash mismatch: {jar_path}")

    if errors:
        print(f"{len(errors)} validation error(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    if skipped and not args.allow_partial:
        print(
            f"{len(skipped)} build(s) were skipped and --allow-partial was not set:",
            file=sys.stderr,
        )
        for s in skipped:
            print(f"  - {s}", file=sys.stderr)
        return 1

    print(f"OK: {len(built)} artifact(s) validated, {len(skipped)} skipped (documented).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
