"""Documents shipped in packages are known files, not unreadable ones (dispatch/documents.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.dispatch.documents import is_document
from cbom_binary_scanner._internal.dispatch.router import route
from cbom_binary_scanner._internal.evidence import CoverageFlag


@pytest.mark.parametrize(
    ("name", "known"),
    [
        ("composer.phar!/vendor/x/LICENSE", True),
        ("jwt-3.3.0.gem!/data.tar.gz!/README.md", True),
        ("phpunit.phar!/src/style.css", True),
        ("app!/LICENSE-MIT", True),
        ("app!/Gemfile", True),
        # code in languages the scanner does not read stays a gap; configs go to their reader
        ("bcrypt.gem!/data.tar.gz!/ext/mri/crypt_blowfish.c", False),
        ("app!/composer.json", False),
        ("app!/main.js", False),
    ],
)
def test_documents(name: str, known: bool) -> None:
    assert is_document(name) is known


def test_a_document_raises_no_gap(tmp_path: Path) -> None:
    licence = tmp_path / "LICENSE"
    licence.write_text("Permission is hereby granted, free of charge ...\n")
    plan = route(licence, display_name="pkg.phar!/LICENSE")
    assert plan.targets == () and not any(
        c.flag is CoverageFlag.UNRECOGNIZED_FORMAT for c in plan.coverage
    )
