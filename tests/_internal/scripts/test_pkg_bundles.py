"""Executables `pkg` built (ingest/script_bundles.py `read_pkg`, dossier 0034).

Each fixture is the end of a real binary -- the payload and pkg's prelude -- cut from what
`npx pkg@5.8.1` / `npx @yao-pkg/pkg@6.25.0` built from `tests/fixtures/scripts/node/app` in
the official node:22 image (`manifest.json`: each command, the full binary's SHA-256 and where
it was cut). The Node runtime before them is 46-93 MB.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any, cast

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.ingest.script_bundles import read_pkg

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "pkg"
APP = REPO / "tests" / "fixtures" / "scripts" / "node" / "app"


def test_a_source_build_gives_the_files_back_byte_for_byte() -> None:
    parts = read_pkg((HERE / "pkg-vercel-src-linux.tail").read_bytes())
    assert parts is not None and not parts.problems
    files = dict(parts.files)
    assert files["app/main.js"] == (APP / "main.js").read_bytes()
    assert files["app/store.js"] == (APP / "store.js").read_bytes()


def test_a_gzip_build_is_inflated() -> None:
    parts = read_pkg((HERE / "pkg-yao-gz-linux.tail").read_bytes())
    assert parts is not None and "compression GZip" in parts.detail
    assert dict(parts.files)["app/main.js"] == (APP / "main.js").read_bytes()


def test_bytecode_only_files_are_a_gap_not_a_guess() -> None:
    parts = read_pkg((HERE / "pkg-yao-linux.tail").read_bytes())
    assert parts is not None
    assert [n for n, _ in parts.files] == ["app/package.json"]
    assert parts.problems == [
        "2 files compiled to V8 bytecode only, no source: /snapshot/app/main.js, "
        "/snapshot/app/store.js"
    ]


def _sites(path: Path) -> list[tuple[str, str, Any]]:
    result = pipeline.scan_artifact(
        path, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    return sorted(
        (
            str(s["api"]),
            str(s.get("algorithm") or ""),
            sorted(
                (k, [str(x) for x in v["values"]])
                for k, v in cast(dict[str, Any], s.get("parameters", {})).items()
            ),
        )
        for s in call_sites(list(result.parameters))
    )


def test_the_packaged_files_report_the_sources_call_sites(tmp_path: Path) -> None:
    exe = tmp_path / "app"
    exe.write_bytes(
        (HERE / "pkg-yao-gz-linux.head").read_bytes()
        + (HERE / "pkg-yao-gz-linux.tail").read_bytes()
    )
    expected = sorted(_sites(APP / "main.js") + _sites(APP / "store.js"))
    assert len(expected) == 24
    assert _sites(exe) == expected
