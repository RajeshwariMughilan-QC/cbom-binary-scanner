"""The disassembler and line tables against CPython's own `dis` (the independent oracle).

The host interpreter is always checked; other interpreters found on PATH (`py -3.X` on
Windows, `python3.X` elsewhere) are checked too, through their own `marshal` + `dis`."""

from __future__ import annotations

import base64
import dis
import json
import marshal
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.python.disasm import (
    const_of,
    instructions,
    jump_target,
    line_of_offsets,
    line_ranges,
    name_index,
    name_of,
)
from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.marshal_reader import CodeObject, load_code, walk
from cbom_binary_scanner._internal.python.opcodes import opcode_table
from tests._internal.python.builders import Code, assemble

HOST = (sys.version_info[0], sys.version_info[1])


def _host_codes(co: types.CodeType) -> list[types.CodeType]:
    out = [co]
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            out += _host_codes(c)
    return out


def _host_lines(co: types.CodeType) -> dict[int, int | None]:
    out: dict[int, int | None] = {}
    for start, end, line in co.co_lines():
        for offset in range(start, end, 2):
            out[offset] = line
    return out


def _check_host_source(source: str, filename: str) -> int:
    co = compile(source, filename, "exec", dont_inherit=True)
    ours = load_code(marshal.dumps(co), HOST)
    hosts, mine = _host_codes(co), walk(ours)
    assert len(hosts) == len(mine)
    count = 0
    for h, o in zip(hosts, mine, strict=True):
        theirs = list(dis.get_instructions(h))
        own = instructions(o)
        assert [(i.offset, i.opname, i.arg) for i in theirs] == [
            (i.offset, i.name, i.arg) for i in own
        ], (filename, h.co_name)
        table = opcode_table(HOST)
        lines = line_of_offsets(o)
        host_lines = _host_lines(h)
        for t, i in zip(theirs, own, strict=True):
            count += 1
            assert lines[i.offset] == host_lines.get(i.offset), (filename, h.co_name, i)
            if table.has_kind(i.opcode, "n"):
                assert name_of(o, i) == t.argval
            if table.has_kind(i.opcode, "c") and not isinstance(t.argval, types.CodeType):
                assert const_of(o, i) == t.argval or t.argval != t.argval
    return count


def test_host_stdlib_sample_agrees_with_dis() -> None:
    root = Path(dis.__file__).parent
    files = [root / "dis.py", root / "ast.py", root / "argparse.py", root / "asyncio" / "tasks.py"]
    files += sorted((root / "json").glob("*.py"))
    total = sum(_check_host_source(p.read_text(encoding="utf-8"), str(p)) for p in files)
    assert total > 10_000


_DUMP = r"""
import base64, dis, json, marshal, sys, types
src = sys.stdin.read()
co = compile(src, "x.py", "exec", dont_inherit=True)
def codes(c):
    out = [c]
    for k in c.co_consts:
        if isinstance(k, types.CodeType):
            out += codes(k)
    return out
items = []
for c in codes(co):
    ins = [(i.offset, i.opname, i.arg,
            i.argval if i.opcode in dis.hasname else None) for i in dis.get_instructions(c)]
    if hasattr(c, "co_lines"):
        lines = {}
        for s, e, l in c.co_lines():
            for off in range(s, e, 2):
                lines[off] = l
    else:
        lines, cur, starts = {}, None, dict(dis.findlinestarts(c))
        for i in dis.get_instructions(c):
            cur = starts.get(i.offset, cur)
            lines[i.offset] = cur
    items.append({"ins": ins, "lines": {str(k): v for k, v in lines.items()}})
print(json.dumps({"v": list(sys.version_info[:2]),
                  "data": base64.b64encode(marshal.dumps(co)).decode(), "codes": items}))
"""

PORTABLE = """
import hashlib as h, os.path
from base64 import b64encode as enc
KEY = 2048
class Box(object):
    def __init__(self, x, y=3, *a, **k):
        self.x = [i * 2 for i in range(x) if i % 2]
        for j in range(y):
            try:
                self.x.append(h.sha256(b"x" * j).hexdigest())
            except (ValueError, KeyError) as e:
                raise RuntimeError("bad %s" % e)
            finally:
                pass
        while self.x and len(self.x) > 1000000:
            self.x.pop()
        return None
def f(a, b=None, *, c=KEY):
    return h.pbkdf2_hmac("sha256", a, b or b"salt", c, dklen=32), enc(a), os.path.join("a", "b")
"""


def _interpreters() -> list[list[str]]:
    found: list[list[str]] = []
    for minor in range(8, 15):
        if (3, minor) == HOST:
            continue
        if sys.platform == "win32":
            launcher = shutil.which("py")
            if launcher is not None:
                probe = subprocess.run(  # noqa: S603 - fixed argv
                    [launcher, f"-3.{minor}", "-c", "pass"], capture_output=True, check=False
                )
                if probe.returncode == 0:
                    found.append([launcher, f"-3.{minor}"])
        elif (path := shutil.which(f"python3.{minor}")) is not None:
            found.append([path])
    return found


def _other_dump(argv: list[str]) -> dict[str, object]:
    done = subprocess.run(  # noqa: S603 - a local interpreter, fixed script
        [*argv, "-I", "-c", _DUMP], input=PORTABLE, capture_output=True, text=True, check=True
    )
    result: dict[str, object] = json.loads(done.stdout)
    return result


@pytest.mark.parametrize("argv", _interpreters() or [None], ids=lambda a: " ".join(a or ["none"]))
def test_other_interpreters_agree_with_their_dis(argv: list[str] | None) -> None:
    if argv is None:
        pytest.skip("no other CPython 3.8-3.14 on PATH")
    dump = _other_dump(argv)
    raw_version = dump["v"]
    assert isinstance(raw_version, list)
    version = (int(raw_version[0]), int(raw_version[1]))
    ours = load_code(base64.b64decode(str(dump["data"])), version)
    codes = dump["codes"]
    assert isinstance(codes, list)
    mine = walk(ours)
    assert len(mine) == len(codes)
    for o, h in zip(mine, codes, strict=True):
        own = instructions(o)
        assert [(i.offset, i.name, i.arg) for i in own] == [tuple(x[:3]) for x in h["ins"]]
        for i, x in zip(own, h["ins"], strict=True):
            if x[3] is not None:
                assert name_of(o, i) == x[3]
        lines = line_of_offsets(o)
        for i in own:
            assert lines[i.offset] == h["lines"].get(str(i.offset)), (version, o.name, i)


# --- synthetic encodings -----------------------------------------------------------------------


def _code(version: tuple[int, int], ops: list[tuple[str, int | None]], **kw: object) -> CodeObject:
    return load_code(Code(version, assemble(version, ops), **kw).dump(), version)  # type: ignore[arg-type]


def test_pre_wordcode_with_extended_arg() -> None:
    code = _code((3, 5), [("LOAD_NAME", 0x10002), ("POP_TOP", None), ("LOAD_CONST", 1)])
    own = instructions(code)
    assert [(i.name, i.arg, i.offset, i.size) for i in own] == [
        ("EXTENDED_ARG", 1, 0, 3),
        ("LOAD_NAME", 0x10002, 3, 3),
        ("POP_TOP", None, 6, 1),
        ("LOAD_CONST", 1, 7, 3),
    ]


def test_wordcode_extended_arg_and_caches() -> None:
    code = _code((3, 12), [("LOAD_CONST", 0x1234), ("LOAD_ATTR", 3), ("RETURN_VALUE", None)])
    own = instructions(code)
    assert [(i.name, i.arg) for i in own] == [
        ("EXTENDED_ARG", 0x12),
        ("LOAD_CONST", 0x1234),
        ("LOAD_ATTR", 3),
        ("RETURN_VALUE", None),
    ]
    assert own[2].size == 2 + 2 * opcode_table((3, 12)).caches[own[2].opcode]


def test_truncated_and_odd_bytecode() -> None:
    table = opcode_table((3, 5))
    raw = bytes([table.numbers["LOAD_CONST"], 0])
    with pytest.raises(PythonFormatError, match="truncated"):
        instructions(load_code(Code((3, 5), raw).dump(), (3, 5)))
    with pytest.raises(PythonFormatError, match="odd"):
        instructions(load_code(Code((3, 9), b"S\x00S").dump(), (3, 9)))
    unknown = instructions(load_code(Code((3, 9), bytes([255, 0])).dump(), (3, 9)))
    assert unknown[0].name == "<255>"


@pytest.mark.parametrize(
    ("version", "ops", "index", "target"),
    [
        ((3, 5), [("NOP", None), ("JUMP_FORWARD", 4)], 1, 1 + 3 + 4),
        ((3, 5), [("JUMP_ABSOLUTE", 9)], 0, 9),
        ((3, 8), [("NOP", None), ("JUMP_FORWARD", 4)], 1, 2 + 2 + 4),
        ((3, 10), [("JUMP_ABSOLUTE", 3)], 0, 6),
        ((3, 10), [("NOP", None), ("JUMP_FORWARD", 3)], 1, 2 + 2 + 6),
        ((3, 12), [("NOP", None), ("NOP", None), ("JUMP_BACKWARD", 2)], 2, 4 + 2 - 4),
        ((3, 14), [("NOP", None), ("NOP", None), ("END_ASYNC_FOR", 1)], 2, 4 + 2 - 2),
        ((3, 12), [("NOP", None)], 0, None),
    ],
)
def test_jump_targets(
    version: tuple[int, int], ops: list[tuple[str, int | None]], index: int, target: int | None
) -> None:
    code = _code(version, ops)
    assert jump_target(code, instructions(code)[index]) == target


def test_name_index_flags_and_bounds() -> None:
    v311 = _code((3, 11), [("LOAD_GLOBAL", 3)], names=("a", "b"))
    assert name_index(v311, instructions(v311)[0]) == 1
    v312 = _code((3, 12), [("LOAD_ATTR", 3), ("LOAD_SUPER_ATTR", 6)], names=("a", "b"))
    own = instructions(v312)
    assert [name_index(v312, i) for i in own] == [1, 1]
    v310 = _code(
        (3, 10), [("LOAD_GLOBAL", 1), ("LOAD_GLOBAL", 9), ("LOAD_CONST", 5)], names=("a", "b")
    )
    own = instructions(v310)
    assert name_of(v310, own[0]) == "b"
    with pytest.raises(PythonFormatError, match="name index"):
        name_of(v310, own[1])
    with pytest.raises(PythonFormatError, match="const index"):
        const_of(v310, own[2])


# --- line tables -------------------------------------------------------------------------------


def test_lnotab_unsigned_before_36_signed_after() -> None:
    ops: list[tuple[str, int | None]] = [("NOP", None)] * 4
    v35 = _code((3, 5), ops, linetable=bytes([1, 200, 2, 1]), firstlineno=10)
    assert line_of_offsets(v35) == {0: 10, 1: 210, 2: 210, 3: 211}
    v36 = _code((3, 6), ops, linetable=bytes([2, 5, 2, 0xFF]), firstlineno=10)
    assert line_of_offsets(v36) == {0: 10, 2: 15, 4: 14, 6: 14}
    assert line_ranges(v36) == [(0, 2, 10), (2, 4, 15), (4, 8, 14)]
    past_end = _code((3, 6), [("NOP", None)], linetable=bytes([2, 1]), firstlineno=3)
    assert line_ranges(past_end) == [(0, 2, 3)]


def test_extended_arg_overflow_wraps_like_dis() -> None:
    table = opcode_table((3, 9))
    ext, load = table.extended_arg, table.numbers["LOAD_CONST"]
    raw = bytes([ext, 0x80, ext, 0, ext, 0, load, 0])
    own = instructions(load_code(Code((3, 9), raw).dump(), (3, 9)))
    assert own[-1].arg == -(2**31)


def test_linetable_310() -> None:
    ops: list[tuple[str, int | None]] = [("NOP", None)] * 3
    code = _code((3, 10), ops, linetable=bytes([2, 1, 0, 3, 2, 0x80, 2, 2]), firstlineno=5)
    assert line_ranges(code) == [(0, 2, 6), (2, 4, None), (4, 6, 11)]
    assert line_of_offsets(code) == {0: 6, 2: None, 4: 11}


def test_location_table_forms() -> None:
    ops: list[tuple[str, int | None]] = [("NOP", None)] * 6
    table = bytes(
        [
            0x80 | (15 << 3),  # no location, 1 unit
            0x80 | (14 << 3),  # long form: line +3, end line, column, end column
            6,
            0,
            1,
            2,
            0x80 | (13 << 3),  # no column: line -1 (svarint 3)
            3,
            0x80 | (11 << 3),  # one line form: line +1
            4,
            5,
            0x80 | (3 << 3),  # short form: same line
            7,
            0x80 | (10 << 3) | 0,  # one line form, +0
            1,
            2,
        ]
    )
    code = _code((3, 12), ops, linetable=table, firstlineno=20)
    assert [line for _, _, line in line_ranges(code)] == [None, 23, 22, 23, 23, 23]


@pytest.mark.parametrize(
    "table",
    [bytes([0x00]), bytes([0x80 | (13 << 3)]), bytes([0x80 | (14 << 3)] + [0x7F] * 12)],
    ids=["no high bit", "truncated", "endless varint"],
)
def test_bad_location_tables(table: bytes) -> None:
    code = _code((3, 12), [("NOP", None)], linetable=table)
    with pytest.raises(PythonFormatError):
        line_ranges(code)
