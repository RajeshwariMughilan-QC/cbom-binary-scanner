"""Executables `deno compile` wrote (ingest/deno_compile.py, dossier 0034).

Each `.cut` fixture is the data block of a real binary that the official `denoland/deno` image
compiled from `tests/fixtures/scripts/deno/web` (`manifest.json` has the release, the full
binary's size and SHA-256, and the cut's offsets); the Deno runtime around it is ~80-100 MB.
`tests/fixtures/scripts/deno/app` (which also bundles `@types/node`, ~2 MB a binary) gave the
same 9 call sites from binaries of all six releases; the dossier has those numbers.
"""

from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path
from typing import Any, cast

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.ingest import deno_compile
from cbom_binary_scanner._internal.ingest.deno_compile import read_deno_compile

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "deno"
MANIFEST = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("fixture", "layout", "names"),
    [
        ("web-1.46.3-linux.cut", "Deno 1.46-2.0, eszip", ["app/main.ts", "app/keys.ts"]),
        ("web-2.0.0-linux.cut", "Deno 1.46-2.0, eszip", ["app/main.ts", "app/keys.ts"]),
        ("web-2.1.4-linux.cut", "Deno 2.1+, entry app/main.ts",
         ["tmp/app/keys.ts", "tmp/app/main.ts"]),
        ("web-2.2.0-linux.cut", "Deno 2.1+, entry main.ts", ["keys.ts", "main.ts"]),
        ("web-2.9.8-linux.cut", "Deno 2.1+, entry main.ts", ["keys.ts", "main.ts"]),
    ],
)  # fmt: skip
def test_each_layout_gives_the_modules(fixture: str, layout: str, names: list[str]) -> None:
    parts = read_deno_compile((HERE / fixture).read_bytes())
    assert parts is not None and not parts.problems
    assert f"({layout})" in parts.detail
    assert [n for n, _ in parts.files] == names
    bodies = b"".join(body for _, body in parts.files)
    assert b'name: "AES-GCM"' in bodies and b"crypto.subtle.digest(HASH" in bodies


def test_the_appended_layout_to_1_45() -> None:
    """Its four offsets are absolute file positions, so the cut is read from its base."""
    cut = (HERE / "web-1.45.5-linux.cut").read_bytes()
    base = -MANIFEST["web-1.45.5-linux.cut"]["cut_from"]
    parts = deno_compile._old_layout(cut, base, cut[-32:], len(cut) - 40, "Deno <= 1.45")
    assert parts is not None and [n for n, _ in parts.files] == ["app/main.ts", "app/keys.ts"]


def test_the_runtime_s_own_magic_is_not_a_bundle() -> None:
    assert read_deno_compile((HERE / "runtime-2.9.8.window").read_bytes()) is None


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


def test_the_compiled_modules_report_the_sources_call_sites(tmp_path: Path) -> None:
    exe = tmp_path / "app"
    exe.write_bytes(
        (HERE / "web-2.9.8-linux.head").read_bytes() + (HERE / "web-2.9.8-linux.cut").read_bytes()
    )
    expected = sorted(_sites(HERE / "web" / "main.ts") + _sites(HERE / "web" / "keys.ts"))
    assert len(expected) == 3
    assert _sites(exe) == expected
