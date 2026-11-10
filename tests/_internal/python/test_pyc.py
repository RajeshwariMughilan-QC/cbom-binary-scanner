"""Magic numbers, pyc headers and the generated tables against the host interpreter."""

from __future__ import annotations

import importlib.util
import marshal
import opcode
import py_compile
import struct
import sys
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.python import magic as magic_mod
from cbom_binary_scanner._internal.python.errors import (
    PythonFormatError,
    UnsupportedPythonVersion,
)
from cbom_binary_scanner._internal.python.magic import (
    DECODED_VERSIONS,
    MagicStatus,
    classify,
    final_magic,
    magic_bytes,
    version_of,
)
from cbom_binary_scanner._internal.python.opcodes import opcode_table
from cbom_binary_scanner._internal.python.pyc import (
    header_size,
    is_pyc,
    make_header,
    parse_header,
    read_pyc,
)
from cbom_binary_scanner._internal.python.tables_generated import MAGIC_VERSIONS, OPCODES

HOST = (sys.version_info[0], sys.version_info[1])


def test_host_magic_is_known_and_final() -> None:
    info = classify(importlib.util.MAGIC_NUMBER)
    assert info is not None
    assert info.version == HOST
    assert info.status is MagicStatus.DECODED
    assert magic_bytes(final_magic(HOST)) == importlib.util.MAGIC_NUMBER


@pytest.mark.parametrize(
    ("version", "magic"),
    [
        ((3, 0), 3131),
        ((3, 5), 3351),
        ((3, 6), 3379),
        ((3, 7), 3394),
        ((3, 8), 3413),
        ((3, 9), 3425),
        ((3, 10), 3439),
        ((3, 11), 3495),
        ((3, 12), 3531),
        ((3, 13), 3571),
        ((3, 14), 3627),
        ((3, 15), 3666),
        ((2, 7), 62211),
    ],
)
def test_final_magic_per_line(version: tuple[int, int], magic: int) -> None:
    """The dossier's table (section 3.1), from CPython's own history."""
    assert final_magic(version) == magic
    assert version_of(magic) == version


def test_classification() -> None:
    assert {(3, m) for m in range(16)} == DECODED_VERSIONS
    assert classify(magic_bytes(3000)) == magic_mod.MagicInfo(3000, (3, 0), MagicStatus.DECODED)
    assert classify(magic_bytes(62211)).status is MagicStatus.PYTHON2  # type: ignore[union-attr]
    assert classify(magic_bytes(3706)).status is MagicStatus.RECOGNISED  # type: ignore[union-attr]
    assert classify(magic_bytes(1)) is None
    assert classify(b"\x00\x00\x00\x00") is None
    assert classify(b"ab") is None
    assert not is_pyc(b"MZ\x90\x00")
    assert len([m for m, v in MAGIC_VERSIONS.items() if v[0] == 3]) >= 214
    with pytest.raises(KeyError):
        final_magic((9, 9))


def test_host_opcode_table_matches_host_dis() -> None:
    table = opcode_table(HOST)
    assert table.numbers == {k: v for k, v in opcode.opmap.items() if v < 256}
    assert table.have_argument == opcode.HAVE_ARGUMENT
    assert table.extended_arg == opcode.EXTENDED_ARG
    for name, number in table.numbers.items():
        assert table.has_kind(number, "c") == (number in opcode.hasconst), name
        assert table.has_kind(number, "n") == (number in opcode.hasname), name
        assert table.has_kind(number, "l") == (number in opcode.haslocal), name
        assert table.has_kind(number, "f") == (number in opcode.hasfree), name
        assert table.has_kind(number, "j") == (number in opcode.hasjrel), name
        caches = getattr(opcode, "_inline_cache_entries", None)
        if isinstance(caches, list):
            assert table.caches.get(number, 0) == caches[number], name
        elif isinstance(caches, dict):
            assert table.caches.get(number, 0) == caches.get(name, 0), name


def test_every_line_has_a_table() -> None:
    assert set(OPCODES) == {(3, m) for m in range(16)}
    for version in OPCODES:
        table = opcode_table(version)
        assert table.names[table.extended_arg] == "EXTENDED_ARG"
        assert table.has_kind(table.numbers["LOAD_CONST"], "c")
    specialised = opcode_table((3, 12))
    number = next(n for n, name in specialised.names.items() if name == "LOAD_ATTR_SLOT")
    assert specialised.base(number) == specialised.numbers["LOAD_ATTR"]
    assert specialised.caches[number] == specialised.caches[specialised.numbers["LOAD_ATTR"]]
    with pytest.raises(UnsupportedPythonVersion):
        opcode_table((2, 7))


@pytest.mark.parametrize(
    "mode",
    [
        py_compile.PycInvalidationMode.TIMESTAMP,
        py_compile.PycInvalidationMode.CHECKED_HASH,
        py_compile.PycInvalidationMode.UNCHECKED_HASH,
    ],
)
def test_real_pyc_files(tmp_path: Path, mode: py_compile.PycInvalidationMode) -> None:
    source = tmp_path / "m.py"
    source.write_text("import hashlib\nX = hashlib.sha256(b'x')\n", encoding="utf-8")
    target = tmp_path / "m.pyc"
    py_compile.compile(str(source), str(target), invalidation_mode=mode, doraise=True)
    data = target.read_bytes()
    pyc = read_pyc(data)
    assert pyc.header.version == HOST
    assert pyc.header.size == 16
    assert pyc.header.hash_based == (mode != py_compile.PycInvalidationMode.TIMESTAMP)
    assert pyc.header.check_source == (mode == py_compile.PycInvalidationMode.CHECKED_HASH)
    if pyc.header.hash_based:
        assert pyc.header.source_hash is not None and pyc.header.mtime is None
    else:
        assert pyc.header.source_size == source.stat().st_size
    assert pyc.code.names[:1] == ("hashlib",)


def test_old_header_layouts() -> None:
    body = marshal.dumps(None)
    v32 = magic_bytes(final_magic((3, 2))) + struct.pack("<I", 7)
    header = parse_header(v32 + body)
    assert (header.size, header.mtime, header.source_size) == (8, 7, None)
    v36 = magic_bytes(final_magic((3, 6))) + struct.pack("<II", 7, 99)
    header = parse_header(v36 + body)
    assert (header.size, header.mtime, header.source_size, header.flags) == (12, 7, 99, 0)
    assert [header_size(v) for v in ((3, 0), (3, 3), (3, 7))] == [8, 12, 16]
    assert make_header((3, 12)) == magic_bytes(3531) + bytes(12)
    assert make_header((3, 5), 3350) == magic_bytes(3350) + bytes(8)


def test_bad_headers() -> None:
    with pytest.raises(PythonFormatError, match="no magic"):
        parse_header(b"MZ\x90\x00")
    with pytest.raises(PythonFormatError, match="unknown pyc magic"):
        parse_header(magic_bytes(9999) + bytes(12))
    with pytest.raises(UnsupportedPythonVersion, match="Python 2") as py2:
        parse_header(magic_bytes(62211) + bytes(4))
    assert py2.value.version == (2, 7)
    with pytest.raises(UnsupportedPythonVersion, match="not decoded"):
        parse_header(magic_bytes(3706) + bytes(12))
    with pytest.raises(PythonFormatError, match="truncated"):
        parse_header(magic_bytes(3531) + bytes(4))
    with pytest.raises(PythonFormatError, match="flags"):
        parse_header(magic_bytes(3531) + struct.pack("<I", 4) + bytes(8))
    with pytest.raises(PythonFormatError):
        read_pyc(importlib.util.MAGIC_NUMBER + bytes(12) + b"i\x01")
