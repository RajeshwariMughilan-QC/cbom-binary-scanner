"""The marshal reader against the host's own `marshal.dumps`, and on hostile input."""

from __future__ import annotations

import marshal
import struct
import sys
import types

import pytest

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.marshal_reader import (
    CodeObject,
    Limits,
    MarshalSlice,
    load_code,
    loads,
    walk,
)
from tests._internal.python.builders import Code, Raw, w_bytes, w_int, w_obj, w_str, w_tuple

HOST = (sys.version_info[0], sys.version_info[1])

SAMPLES: list[object] = [
    None,
    True,
    False,
    0,
    -1,
    2**31 - 1,
    -(2**31),
    2**31,
    2**64 + 12345,
    -(2**100),
    1.5,
    float("inf"),
    -0.0,
    1 + 2j,
    b"",
    b"\x00\xff" * 40,
    "",
    "ascii",
    "x" * 300,
    "naïve ✓ \U0001f512",
    (),
    (1,),
    tuple(range(300)),
    [1, "two", b"3"],
    {"a": 1, 2: (3, 4)},
    {1, 2, 3},
    frozenset({"a", "b"}),
    Ellipsis,
    StopIteration,
    ("shared", "shared", ("shared",)),
]


@pytest.mark.parametrize("version", [0, 1, 2, 3, 4])
@pytest.mark.parametrize("value", SAMPLES, ids=repr)
def test_values_match_host_marshal(value: object, version: int) -> None:
    data = marshal.dumps(value, version)  # type: ignore[arg-type]
    ours, end = loads(data, HOST)
    assert end == len(data)
    assert ours == value
    assert type(ours) is type(value)


def _host_codes(co: types.CodeType) -> list[types.CodeType]:
    out = [co]
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            out += _host_codes(c)
    return out


SOURCE = """
import hashlib as h
from os import path as p
X = 2048
class K:
    def m(self, a, /, b, *, c=3, **kw):
        def inner():
            return a + b
        return [i * 1.5 for i in range(c)], inner, {1, 2}, frozenset({"q"})
async def coro(x):
    try:
        await x
    except (ValueError, KeyError) as e:
        raise RuntimeError("bad") from e
    finally:
        print(h.sha256(b"x" * 100).hexdigest(), p, -5, 10**30, 2j, ...)
lam = lambda q=None: q
"""


def test_code_objects_match_host() -> None:
    co = compile(SOURCE, "sample.py", "exec")
    data = marshal.dumps(co)
    ours = load_code(data, HOST)
    hosts = _host_codes(co)
    mine = walk(ours)
    assert len(mine) == len(hosts)
    for o, h in zip(mine, hosts, strict=True):
        assert o.code == h.co_code
        assert o.names == h.co_names
        assert o.varnames == h.co_varnames
        assert o.freevars == h.co_freevars
        assert o.cellvars == h.co_cellvars
        assert o.name == h.co_name
        assert o.filename == h.co_filename
        assert o.firstlineno == h.co_firstlineno
        assert o.argcount == h.co_argcount
        assert o.posonlyargcount == h.co_posonlyargcount
        assert o.kwonlyargcount == h.co_kwonlyargcount
        assert o.flags == h.co_flags
        assert o.stacksize == h.co_stacksize
        assert o.linetable == h.co_linetable
        assert o.exceptiontable == h.co_exceptiontable
        assert o.qualname == h.co_qualname
        plain = [c for c in h.co_consts if not isinstance(c, types.CodeType)]
        assert [c for c in o.consts if not isinstance(c, CodeObject)] == plain


def test_walk_visits_a_shared_code_object_once() -> None:
    inner = Code((3, 9), b"S\x00", name="f").dump()
    flagged = Raw(bytes([inner[0] | 0x80]) + inner[1:])  # remembered as reference 0
    co = Code((3, 9), b"S\x00", consts=[flagged, Raw(b"r" + struct.pack("<I", 0))])
    ours = load_code(co.dump(), (3, 9))
    assert ours.consts[0] is ours.consts[1]
    assert [c.name for c in walk(ours)] == ["<module>", "f"]


@pytest.mark.parametrize("version", [(3, 0), (3, 5), (3, 7), (3, 8), (3, 10), (3, 11), (3, 14)])
def test_hand_built_layouts(version: tuple[int, int]) -> None:
    co = Code(version, b"d\x00S\x00", consts=[None, "k"], names=("a",), varnames=("v",), name="f")
    ours = load_code(co.dump(), version)
    assert ours.version == version
    assert ours.consts == (None, "k")
    assert ours.names == ("a",)
    assert ours.varnames == ("v",)
    assert ours.name == "f"
    assert ours.qualname == ("f" if version >= (3, 11) else "")


def test_old_type_codes() -> None:
    assert loads(b"I" + struct.pack("<q", -(2**40)), HOST)[0] == -(2**40)
    assert loads(b"f\x031.5", HOST)[0] == 1.5
    assert loads(b"x\x011\x012", HOST)[0] == 1 + 2j
    assert loads(b"t" + struct.pack("<i", 2) + b"ab", HOST)[0] == "ab"
    assert loads(b"A" + struct.pack("<i", 2) + b"ab", HOST)[0] == "ab"
    assert loads(b"Z\x02ab", HOST)[0] == "ab"
    value = loads(b":" + w_int(1) + b"N" + w_int(2), (3, 14))[0]
    assert value == MarshalSlice(1, None, 2)


BAD: dict[str, bytes] = {
    "empty": b"",
    "unknown type": b"\x01",
    "truncated int": b"i\x00\x00",
    "negative tuple size": b"(" + struct.pack("<i", -1),
    "huge tuple size": b"(" + struct.pack("<i", 2**30),
    "huge string size": b"u" + struct.pack("<i", 2**30) + b"ab",
    "huge bytes size": b"s" + struct.pack("<i", 2**31 - 1),
    "huge long": b"l" + struct.pack("<i", 2**30),
    "long digit out of range": b"l" + struct.pack("<i", 1) + b"\xff\xff",
    "unnormalised long": b"l" + struct.pack("<i", 2) + b"\x01\x00\x00\x00",
    "bad float text": b"f\x03abc",
    "bad float bytes": b"f\x02\xff\xfe",
    "bad utf-8": b"u" + struct.pack("<i", 2) + b"\xc3\x28",
    "invalid ref": b"r" + struct.pack("<I", 0),
    "self ref": b"\xa8" + struct.pack("<i", 1) + b"r" + struct.pack("<I", 0),
    "unhashable dict key": b"{" + b"[" + struct.pack("<i", 0) + b"N0",
    "unhashable set item": b"<" + struct.pack("<i", 1) + b"[" + struct.pack("<i", 0),
    "unterminated dict": b"{" + w_int(1) + w_int(2),
    "truncated binary float": b"g\x00\x00",
    "truncated short str": b"z\x05ab",
}


@pytest.mark.parametrize("data", list(BAD.values()), ids=list(BAD))
def test_malformed_raises_controlled_error(data: bytes) -> None:
    with pytest.raises(PythonFormatError):
        loads(data, HOST)


def test_every_truncation_of_a_real_code_object_is_controlled() -> None:
    data = marshal.dumps(compile(SOURCE, "s.py", "exec"))
    for cut in range(0, len(data), 7):
        with pytest.raises(PythonFormatError):
            load_code(data[:cut], HOST)


def test_deep_nesting_is_limited() -> None:
    depth = 10_000
    data = b")\x01" * depth + b"N"
    with pytest.raises(PythonFormatError, match="nesting"):
        loads(data, HOST)
    assert loads(b")\x01" * 50 + b"N", HOST, limits=Limits(max_depth=60))[1] == 101


def test_object_and_input_limits() -> None:
    data = marshal.dumps(tuple(range(100)))
    with pytest.raises(PythonFormatError, match="objects"):
        loads(data, HOST, limits=Limits(max_objects=50))
    with pytest.raises(PythonFormatError, match="limit"):
        loads(data, HOST, limits=Limits(max_input=10))
    with pytest.raises(PythonFormatError, match="digits"):
        loads(marshal.dumps(2**1000), HOST, limits=Limits(max_long_digits=10))


def test_code_field_types_are_checked() -> None:
    good = Code((3, 9), b"S\x00").dump()
    with pytest.raises(PythonFormatError, match="co_code"):
        load_code(good.replace(w_bytes(b"S\x00"), w_int(5), 1), (3, 9))
    with pytest.raises(PythonFormatError, match="co_consts"):
        load_code(good.replace(w_tuple([]), w_int(1), 1), (3, 9))
    with pytest.raises(PythonFormatError, match="co_names"):
        bad = Code((3, 9), b"S\x00", names=("a",)).dump()
        load_code(bad.replace(w_str("a"), w_int(1), 1), (3, 9))
    with pytest.raises(PythonFormatError, match="co_filename"):
        load_code(good.replace(w_str("t.py"), w_int(1), 1), (3, 9))
    with pytest.raises(PythonFormatError, match="localspluskinds"):
        bad = Code((3, 12), b"S\x00", varnames=("v",)).dump()
        load_code(bad.replace(w_bytes(b"\x20"), w_bytes(b"\x20\x20"), 1), (3, 12))
    with pytest.raises(PythonFormatError, match="expected a code object"):
        load_code(w_obj(1), (3, 9))
