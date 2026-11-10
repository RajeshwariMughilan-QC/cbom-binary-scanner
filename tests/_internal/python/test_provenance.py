"""The Python readers' own rules (dossier 0024, decisions 2 and 3): no GPL-family library, no
host `marshal` / `dis` on input, nothing executed."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = (
    Path(__file__).resolve().parents[3] / "src" / "cbom_binary_scanner" / "_internal" / "python"
)
FORBIDDEN_IMPORTS = {
    "marshal",  # the host's unmarshaller: own version only, not hardened (arXiv 2608.12853)
    "dis",
    "opcode",
    "importlib",
    "xdis",  # GPL-2.0
    "uncompyle6",  # GPL-3.0
    "decompyle3",  # GPL-3.0
    "pycdc",  # GPL-3.0
    "pyinstxtractor",  # GPL-3.0
    "PyInstaller",  # GPL-2.0+ with bootloader exception
    "nuitka",  # AGPL-3.0
    "pylingual",  # GPL-3.0
}
FORBIDDEN_CALLS = {"exec", "eval", "compile", "__import__"}
# source.py compiles a script (decision 4: compiled, never run) and serialises the host's own
# code object with `marshal.dumps` so the same reader walks it; nothing is ever unmarshalled.
SOURCE_ALLOWED = {"marshal", "compile"}


@pytest.mark.parametrize("path", sorted(PACKAGE.glob("*.py")), ids=lambda p: p.name)
def test_no_forbidden_imports_or_execution(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            roots = {(node.module or "").split(".")[0]}
        else:
            roots = set()
        allowed = SOURCE_ALLOWED if path.name == "source.py" else set()
        assert not roots & FORBIDDEN_IMPORTS - allowed, (path.name, roots)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS - allowed, (path.name, node.func.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in {("marshal", "loads"), ("marshal", "load")}
