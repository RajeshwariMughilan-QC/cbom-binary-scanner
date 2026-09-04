#!/usr/bin/env python3
"""Compiles the Kotlin fixtures under corpus/fixtures/kotlin/ with kotlinc and
copies the resulting .jar into the corpus build output, alongside a manifest
entry. Kept separate from build_corpus.py because Kotlin fixtures are source
checked into the repo (not cloned from a pinned upstream ref), so the build
step is a straight compile rather than clone-then-recipe.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "kotlin"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/corpus/build/kotlin")
    out_dir.mkdir(parents=True, exist_ok=True)
    jar_path = out_dir / "crypto-usage-fixture.jar"

    sources = sorted(FIXTURES_DIR.glob("*.kt"))
    if not sources:
        print(f"no .kt fixtures found under {FIXTURES_DIR}", file=sys.stderr)
        return 1

    cmd = ["kotlinc", *[str(s) for s in sources], "-include-runtime", "-d", str(jar_path)]
    print(f"  $ {' '.join(cmd)}")
    subprocess.run(cmd, check=True)  # noqa: S603 -- fixed, reviewed compiler invocation

    manifest = {
        "kotlin_fixtures": [
            {
                "path": str(jar_path.relative_to(out_dir.parent)),
                "sha256": _sha256(jar_path),
                "size_bytes": jar_path.stat().st_size,
                "sources": [s.name for s in sources],
            }
        ]
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Built {jar_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
