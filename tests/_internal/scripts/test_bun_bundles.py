"""Executables `bun build --compile` wrote (ingest/script_bundles.py, dossier 0034).

Each fixture is the end of a real binary: the module graph, `Offsets`, the trailer and what
follows, cut from the executable the official `oven/bun` image compiled from
`tests/fixtures/scripts/node/app` (`manifest.json` has each build command, the full binary's
size and SHA-256, and where it was cut). The Bun runtime before the graph is ~100 MB.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any, cast

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.ingest.script_bundles import read_bun_graph

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "bun"
APP = REPO / "tests" / "fixtures" / "scripts" / "node" / "app"


@pytest.mark.parametrize(
    ("fixture", "layout", "name"),
    [
        ("bun-1.1.0-linux.tail", "Bun 1.1", "o-linux.js"),
        ("bun-1.2.0-win.exe.tail", "Bun 1.2-1.3", "o-win.exe.js"),
        ("bun-1.3.0-linux.tail", "Bun 1.2-1.3", "o-linux.js"),
        ("bun-1.4.4-win.exe.tail", "Bun 1.4", "o-win.exe.js"),
    ],
)
def test_each_record_layout_gives_the_bundled_module(fixture: str, layout: str, name: str) -> None:
    parts = read_bun_graph((HERE / fixture).read_bytes())
    assert parts is not None and not parts.problems
    assert f"({layout} module graph)" in parts.detail
    assert [n for n, _ in parts.files] == [name]  # the entry point, named after the executable
    body = parts.files[0][1]
    assert body.startswith(b"// @bun\n") and b'createCipheriv("aes-192-cbc"' in body


def test_a_graph_of_several_files() -> None:
    parts = read_bun_graph((HERE / "multi-1.4.4-linux.tail").read_bytes())
    assert parts is not None
    assert [n for n, _ in parts.files] == ["m.js", "data-hvs6h2nf.txt"]
    assert parts.files[1][1] == b"hello"  # a `file` loader asset keeps its name


def test_the_runtime_s_own_trailer_string_is_not_a_graph() -> None:
    assert read_bun_graph((HERE / "runtime-1.4.4.window").read_bytes()) is None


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


def test_the_bundled_module_reports_the_sources_call_sites(tmp_path: Path) -> None:
    """Bun rewrites the code (`var`, `__require = import.meta.require`, functions before the
    `var`s they read, both files in one module); the values must survive that."""
    exe = tmp_path / "app"
    exe.write_bytes(
        (HERE / "bun-1.3.0-linux.head").read_bytes() + (HERE / "bun-1.3.0-linux.tail").read_bytes()
    )
    expected = sorted(_sites(APP / "main.js") + _sites(APP / "store.js"))
    assert len(expected) == 24
    assert _sites(exe) == expected
