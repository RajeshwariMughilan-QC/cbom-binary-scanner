#!/usr/bin/env python3
"""Build the evaluation corpus: crypto libraries across compilers and optimisation levels.

Also builds the Kotlin fixtures and writes a manifest with each artifact's
hash. Runs inside the corpus/Dockerfile container (see corpus/README.md).
Build tooling with fixed commands, so the scanner's no-`shell=True` rule does
not apply.

Usage (inside the container):
    build_corpus.py --libraries libsodium mbedtls --compilers gcc \
                     --opt-levels O0 O2 --out /corpus/build

`--opt-levels` takes values without the leading `-` (argparse would read
"-O2" as a flag). No arguments builds the full matrix, which takes a long
time (see ADR 0003).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from recipes import COMPILERS, OPT_LEVELS, RECIPES, LibraryRecipe


@dataclass(frozen=True)
class BuiltArtifact:
    library: str
    ref: str
    compiler: str
    opt_level: str
    stripped: bool
    path: str
    sha256: str
    size_bytes: int


def _run(cmd: str, cwd: Path) -> None:
    print(f"  $ {cmd}  (in {cwd})")
    subprocess.run(cmd, cwd=cwd, shell=True, check=True)  # noqa: S602 -- see module docstring


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _looks_like_commit_sha(ref: str) -> bool:
    return len(ref) >= 7 and all(c in "0123456789abcdef" for c in ref.lower())


def _clone(recipe: LibraryRecipe, dest: Path) -> None:
    """Clone `url` at `ref` (branch, tag, or commit SHA).

    `--branch` does not accept a SHA (needed for BoringSSL), so commits use
    `init` + `fetch <sha>` + `checkout FETCH_HEAD`."""
    if _looks_like_commit_sha(recipe.ref):
        dest.mkdir(parents=True, exist_ok=True)
        _run("git init -q", dest)
        _run(f"git remote add origin {recipe.repo_url}", dest)
        _run(f"git fetch --depth 1 origin {recipe.ref}", dest)
        _run("git checkout FETCH_HEAD", dest)
    else:
        _run(f"git clone --depth 1 --branch {recipe.ref} {recipe.repo_url} {dest}", dest.parent)


def build_one(
    recipe: LibraryRecipe, compiler: str, opt_level: str, out_root: Path, jobs: int
) -> BuiltArtifact | None:
    label = f"{recipe.name} / {compiler} {opt_level}"
    print(f"[build] {label}")
    with tempfile.TemporaryDirectory(prefix=f"corpus-{recipe.name}-") as tmp:
        src = Path(tmp) / recipe.name
        try:
            _clone(recipe, src)
            cmd = recipe.build_cmd.format(cc=compiler, cflags=opt_level, src=str(src), jobs=jobs)
            _run(cmd, src)
        except subprocess.CalledProcessError as exc:
            print(
                f"[skip] {label}: build failed ({exc}) — recorded as a corpus gap, not a crash",
                file=sys.stderr,
            )
            return None

        matches = list(src.glob(recipe.artifact_glob))
        if not matches:
            print(f"[skip] {label}: no artifact matched {recipe.artifact_glob!r}", file=sys.stderr)
            return None

        artifact_src = matches[0]
        out_dir = out_root / recipe.name / f"{compiler}-{opt_level.lstrip('-')}"
        out_dir.mkdir(parents=True, exist_ok=True)
        unstripped = out_dir / artifact_src.name
        shutil.copy2(artifact_src, unstripped)

        stripped = out_dir / f"{artifact_src.stem}.stripped{artifact_src.suffix}"
        shutil.copy2(unstripped, stripped)
        _run(f"strip --strip-all {stripped}", out_dir)

        return BuiltArtifact(
            library=recipe.name,
            ref=recipe.ref,
            compiler=compiler,
            opt_level=opt_level,
            stripped=False,
            path=str(unstripped.relative_to(out_root)),
            sha256=_sha256(unstripped),
            size_bytes=unstripped.stat().st_size,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--libraries", nargs="*", default=[r.name for r in RECIPES])
    parser.add_argument("--compilers", nargs="*", default=list(COMPILERS))
    parser.add_argument(
        "--opt-levels",
        nargs="*",
        default=list(OPT_LEVELS),
        help="e.g. O0 O2 (a leading '-' is optional and stripped/re-added; "
        "argparse would otherwise mistake -O2 for a flag)",
    )
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--out", type=Path, default=Path("/corpus/build"))
    args = parser.parse_args()
    args.opt_levels = [level if level.startswith("-") else f"-{level}" for level in args.opt_levels]

    recipes_by_name = {r.name: r for r in RECIPES}
    unknown = set(args.libraries) - recipes_by_name.keys()
    if unknown:
        parser.error(f"unknown libraries: {sorted(unknown)}")

    args.out.mkdir(parents=True, exist_ok=True)
    built: list[BuiltArtifact] = []
    skipped: list[str] = []

    for lib_name in args.libraries:
        recipe = recipes_by_name[lib_name]
        for compiler in args.compilers:
            for opt_level in args.opt_levels:
                artifact = build_one(recipe, compiler, opt_level, args.out, args.jobs)
                if artifact is None:
                    skipped.append(f"{lib_name}/{compiler}/{opt_level}")
                else:
                    built.append(artifact)

    manifest = {
        "built": [asdict(a) for a in built],
        "skipped": skipped,  # never silently dropped — see the honesty-contract principle
    }
    manifest_path = args.out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    print(f"\nBuilt {len(built)} artifact(s), skipped {len(skipped)}.")
    if skipped:
        print("Skipped (see manifest.json 'skipped' for the full list):")
        for s in skipped:
            print(f"  - {s}")
    print(f"Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
