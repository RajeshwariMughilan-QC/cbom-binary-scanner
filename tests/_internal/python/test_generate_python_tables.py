"""scripts/generate_python_tables.py: its parsers on small inputs, and `--check` when the pinned
CPython sources are present (vendored under vendor/cpython-bytecode-tables in a later phase)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "generate_python_tables", ROOT / "scripts" / "generate_python_tables.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GEN = _generator()

HISTORY = """
# Known values:
#     Python 2.7a0  62211 (introduce MAP_ADD and SET_ADD)
#     Python 3000:   3000
#                    3010 (removed UNARY_CONVERT)
#     Python 3.0b1: 3131 (lexical exception stacking, including POP_EXCEPT
#                          #3021)
#     Python 3.12b1 3531 (Add PEP 695 changes)
    Python 3.17 will start with 3750
"""


def test_magic_history() -> None:
    assert GEN.parse_magic_history(HISTORY) == {
        62211: (2, 7),
        3000: (3, 0),
        3010: (3, 0),
        3131: (3, 0),
        3531: (3, 12),
    }
    with pytest.raises(ValueError, match="magic 3000"):
        GEN.parse_magic_history("Python 3.1a1 3000 (x)\nPython 3.2a1 3000 (y)\n")


OPCODE_PY = """
hasconst = []
hasname = []
def def_op(name, op):
    opmap[name] = op
def_op('POP_TOP', 1)
HAVE_ARGUMENT = 90
name_op('STORE_NAME', 90)
jrel_op('JUMP_FORWARD', 110)
jabs_op('JUMP_ABSOLUTE', 113)
def_op('LOAD_CONST', 100)
hasconst.append(100)
pseudo_op('JUMP', 256, ['JUMP_FORWARD'])
EXTENDED_ARG = 144
_specializations = {"LOAD_CONST": ["LOAD_CONST__LOAD_FAST"]}
_cache_format = {"LOAD_CONST": {"counter": 1}, "POP_TOP": {}}
other = compute()
"""


def test_opcode_py_parser() -> None:
    table, cache_format, specializations = GEN.parse_opcode_py(OPCODE_PY)
    assert table.opmap == {
        "POP_TOP": 1,
        "STORE_NAME": 90,
        "JUMP_FORWARD": 110,
        "JUMP_ABSOLUTE": 113,
        "LOAD_CONST": 100,
    }
    assert (table.have_argument, table.extended_arg) == (90, 144)
    table.caches = GEN._cache_entries(cache_format)
    assert table.opcodes()["LOAD_CONST"] == (100, "c", 1)
    assert table.opcodes()["STORE_NAME"] == (90, "n", 0)
    assert GEN._specializations(specializations) == {"LOAD_CONST__LOAD_FAST": "LOAD_CONST"}
    with pytest.raises(ValueError):
        GEN._specializations([])
    with pytest.raises(ValueError):
        GEN._cache_entries([])


def test_metadata_readers() -> None:
    meta = GEN._module_assignments(
        "opmap = frozendict(CACHE=0, LOAD_CONST=82)\n"
        "_specializations = frozendict({'LOAD_CONST': ('LOAD_CONST_MORTAL',)})\n"
        "HAVE_ARGUMENT = 43\n"
        "skipped = {name: 1 for name in ()}\n"
    )
    assert meta["opmap"] == {"CACHE": 0, "LOAD_CONST": 82}
    assert GEN._specializations(meta["_specializations"]) == {"LOAD_CONST_MORTAL": "LOAD_CONST"}
    assert "skipped" not in meta
    header = (
        "#define OPCODE_HAS_ARG(OP) (_PyOpcode_opcode_metadata[OP].flags & (HAS_ARG_FLAG))\n"
        "const struct opcode_metadata _PyOpcode_opcode_metadata[267] = {\n"
        "    [LOAD_CONST] = { true, INSTR_FMT_IB, HAS_ARG_FLAG | HAS_CONST_FLAG },\n"
        "    [LOAD_ATTR] = { true, INSTR_FMT_IBC, HAS_ARG_FLAG | HAS_NAME_FLAG },\n"
        "};\n"
    )
    assert GEN._metadata_flags(header) == {"LOAD_CONST": {"c", "x"}, "LOAD_ATTR": {"n", "x"}}
    with pytest.raises(ValueError, match="not found"):
        GEN._metadata_flags("nothing")
    assert GEN._header_defines("#define LOAD_CONST   100\n#define X y\n") == {"LOAD_CONST": 100}


def test_missing_sources(tmp_path: Path) -> None:
    assert GEN.main(["--source", str(tmp_path / "absent")]) == 2


def test_generated_file_is_current_when_sources_are_present() -> None:
    source = GEN.default_source()
    if not source.is_dir():
        pytest.skip("pinned CPython sources not vendored yet (vendor/cpython-bytecode-tables)")
    assert GEN.main(["--source", str(source), "--check"]) == 0
