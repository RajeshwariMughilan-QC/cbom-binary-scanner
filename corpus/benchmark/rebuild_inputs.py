#!/usr/bin/env python3
"""Rebuild the frozen benchmark's inputs and record what was built.

The benchmark (W0 of `docs/plans/coverage-leadership-roadmap.md`) is three
kinds of input:

- **corpus builds** — the six source-built libraries at gcc -O2, unstripped
  and stripped (`corpus/recipes.py`, pinned refs, built in Docker);
- **pinned packages** — Debian/Ubuntu/Alpine shared libraries and Go
  toolchain binaries, each verified against a pinned SHA-256
  (`corpus/scripts/fetch_deb_fixtures.py`, `fetch_go_fixtures.py`);
- **checked-in fixtures** — managed bytecode, configuration files,
  keystores and certificates under `tests/fixtures/`.

Nothing here is vendored: inputs live in the gitignored `corpus/build/`.
This script runs the fetchers (and, with `--docker`, the corpus build), then
writes `corpus/benchmark/inputs.json`: every input the scorecard scores,
with its SHA-256, so a later run can tell "the scanner changed" from "the
input changed". Source builds are not bit-reproducible across toolchain
image rebuilds; their hashes are recorded, not enforced.

    python corpus/benchmark/rebuild_inputs.py            # packages + Go, then record
    python corpus/benchmark/rebuild_inputs.py --docker   # also the gcc -O2 corpus builds
    python corpus/benchmark/rebuild_inputs.py --record-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD = REPO_ROOT / "corpus" / "build"
HERE = Path(__file__).resolve().parent
INPUTS = HERE / "inputs.json"

# The six source-built libraries the 2026-09-30 reference inventory covers.
SOURCE_BUILT = ("boringssl", "libsodium", "libtomcrypt", "mbedtls", "openssl", "wolfssl")
SOURCE_ARTIFACTS = {
    "boringssl": "libcrypto",
    "libsodium": "libsodium",
    "libtomcrypt": "libtomcrypt",
    "mbedtls": "libmbedcrypto",
    "openssl": "libcrypto",
    "wolfssl": "libwolfssl",
}
GO_INPUTS = ("go/go-go1.15.15", "go/go-go1.23.4")
FIXTURE_INPUTS = (
    "tests/fixtures/managed/java_classes/CryptoUsage.class",
    "tests/fixtures/managed/java_classes/IndyCrypto.class",
    "tests/fixtures/managed/java_classes/ParamUsage.class",
    "tests/fixtures/native/param_classes.dex",
    "tests/fixtures/native/concat_classes.dex",
    "tests/fixtures/managed/dotnet_dll/ParamUsage.dll",
    "tests/fixtures/artifact_config/server/nginx/nginx.conf",
    "tests/fixtures/artifact_config/server/apache/ssl.conf",
    "tests/fixtures/artifact_config/server/haproxy/haproxy.cfg",
    "tests/fixtures/artifact_config/server/ssh/sshd_config",
    "tests/fixtures/artifact_config/server/ssh/ssh_config",
    "tests/fixtures/artifact_config/default_password.p12",
    "tests/fixtures/artifact_config/empty_password.p12",
    "tests/fixtures/artifact_config/self_signed.p12",
    "tests/fixtures/artifact_config/default_password.jks",
    "tests/fixtures/artifact_config/self_signed.jks",
    "tests/fixtures/artifact_config/self_signed_cert.pem",
    "tests/fixtures/artifact_config/lets_encrypt_r10_intermediate.pem",
)


def _run(command: list[str]) -> None:
    print("+", " ".join(command))
    subprocess.run(command, check=True)  # noqa: S603 -- fixed developer command


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _docker_build() -> None:
    _run(["docker", "build", "-t", "cbom-corpus-builder", str(REPO_ROOT / "corpus")])
    # MSYS_NO_PATHCONV: Git Bash would otherwise rewrite /corpus into a Windows path.
    os.environ["MSYS_NO_PATHCONV"] = "1"
    mount = f"{(REPO_ROOT / 'corpus').resolve()}:/corpus"
    _run(
        [
            *("docker", "run", "--rm", "-v", mount, "cbom-corpus-builder", "--libraries"),
            *SOURCE_BUILT,
            *("--compilers", "gcc", "--opt-levels", "O2"),
        ]
    )


def _package_entries() -> list[dict[str, object]]:
    manifest = BUILD / "deb_fixtures_manifest.json"
    if not manifest.is_file():
        return []
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    rows = raw["fixtures"] if isinstance(raw, dict) else raw
    entries = []
    for row in rows:
        rel = str(row["so_path"]).replace("\\", "/")
        entries.append(
            {
                "path": f"corpus/build/{rel}",
                "kind": "native",
                "library": rel.split("/", 1)[0],
                "version": row.get("extracted_version"),
                "provenance": row["url"],
            }
        )
    return entries


def record() -> int:
    entries: list[dict[str, object]] = []
    for library in SOURCE_BUILT:
        stem = SOURCE_ARTIFACTS[library]
        for suffix in (".a", ".stripped.a"):
            entries.append(
                {
                    "path": f"corpus/build/{library}/gcc-O2/{stem}{suffix}",
                    "kind": "native",
                    "library": library,
                    "version": None,
                    "provenance": "corpus/recipes.py (pinned ref), gcc -O2",
                }
            )
    entries.extend(_package_entries())
    for go in GO_INPUTS:
        entries.append(
            {
                "path": f"corpus/build/{go}",
                "kind": "native",
                "library": "go",
                "version": go.rsplit("go", 1)[1],
                "provenance": "corpus/scripts/fetch_go_fixtures.py (go.dev SHA-256)",
            }
        )
    for fixture in FIXTURE_INPUTS:
        kind = "config" if "artifact_config" in fixture else "managed"
        entries.append(
            {
                "path": fixture,
                "kind": kind,
                "library": None,
                "version": None,
                "provenance": "checked in",
            }
        )
    missing = 0
    for entry in entries:
        path = REPO_ROOT / str(entry["path"])
        entry["sha256"] = _sha256(path) if path.is_file() else None
        if entry["sha256"] is None:
            missing += 1
            print(f"  not built: {entry['path']}")
    INPUTS.write_text(json.dumps({"inputs": entries}, indent=1) + "\n", encoding="utf-8")
    print(f"recorded {len(entries)} inputs ({missing} not present) -> {INPUTS}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--docker", action="store_true", help="also run the gcc -O2 corpus build")
    parser.add_argument("--record-only", action="store_true", help="only rewrite inputs.json")
    args = parser.parse_args(argv)
    if not args.record_only:
        _run(
            [
                sys.executable,
                str(REPO_ROOT / "corpus/scripts/fetch_deb_fixtures.py"),
                "--out",
                str(BUILD),
            ]
        )
        _run([sys.executable, str(REPO_ROOT / "corpus/scripts/fetch_go_fixtures.py")])
        if args.docker:
            _docker_build()
    return record()


if __name__ == "__main__":
    raise SystemExit(main())
