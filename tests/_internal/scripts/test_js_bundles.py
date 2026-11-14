"""JavaScript bundlers' output (dossier 0034, milestone 5): esbuild's `__toESM(require(...))`,
`(0, import_x.f)(...)` and minified names, webpack's `__webpack_require__("crypto")` (named ids)
and production module table (`a(598)` with `598: e => {e.exports = require("node:crypto")}`).
Each bundle of tests/fixtures/scripts/node/app must give the sources' 24 call sites."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any, cast

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites

REPO = Path(__file__).resolve().parents[3]
APP = REPO / "tests" / "fixtures" / "scripts" / "node" / "app"
BUNDLES = REPO / "tests" / "fixtures" / "scripts" / "node" / "bundles"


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


@pytest.mark.parametrize(
    "bundle", ["esbuild.js", "esbuild.min.js", "webpack-dev.js", "webpack-prod.js"]
)
def test_a_bundle_reports_the_sources_call_sites(bundle: str) -> None:
    expected = sorted(_sites(APP / "main.js") + _sites(APP / "store.js"))
    assert len(expected) == 24
    assert _sites(BUNDLES / bundle) == expected
