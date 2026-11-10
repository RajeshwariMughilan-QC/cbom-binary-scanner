"""The PyInstaller reader on archives built here from the layout facts (dossier 0024, 3.2)."""

from __future__ import annotations

import importlib.util
import marshal
import struct
import sys
import zlib

import pytest

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.facts import code_facts
from cbom_binary_scanner._internal.python.magic import final_magic, magic_bytes
from cbom_binary_scanner._internal.python.pyc import read_pyc
from cbom_binary_scanner._internal.python.pyinstaller import (
    COOKIE_MAGIC,
    Limits,
    find_carchive,
    inflate,
    read_bundle,
    read_pyz,
    read_pyz_entry,
)
from tests._internal.python.builders import COOKIE, carchive, pyz

HOST = (sys.version_info[0], sys.version_info[1])
MAGIC = importlib.util.MAGIC_NUMBER
HOST_PYVER = HOST[0] * 100 + HOST[1]


def _code(source: str, name: str) -> bytes:
    return marshal.dumps(compile(source, name, "exec"))


SCRIPT = _code("import app.crypto\napp.crypto.run()\n", "main.py")
MODULE = _code("import hashlib\ndef run():\n    return hashlib.sha3_256(b'x')\n", "crypto.py")
PACKAGE = _code("from . import crypto\n", "__init__.py")
BOOT = _code("import sys\n", "pyimod01.py")


def _bundle_bytes(**kw: object) -> bytes:
    archive = pyz(MAGIC, {"app": (1, PACKAGE), "app.crypto": (0, MODULE), "notes": (2, b"x")})
    full_pyc = MAGIC + bytes(12) + BOOT
    return carchive(
        [
            ("struct", "m", full_pyc, True),
            ("main", "s", SCRIPT, True),
            ("PYZ-00.pyz", "z", archive, False),
            ("libcrypto.so.3", "b", b"\x7fELF fake library", True),
            ("certifi/cacert.pem", "x", b"-----BEGIN CERTIFICATE-----", False),
            ("pyi-runtime-option", "o", b"", False),
        ],
        pyver=HOST_PYVER,
        **kw,  # type: ignore[arg-type]
    )


def test_bundle_modules_and_files() -> None:
    bundle = read_bundle(_bundle_bytes())
    assert bundle is not None
    archive = bundle.archive
    assert archive.python_version == HOST
    assert archive.python_library == "libpython3.12.so.1.0"
    assert archive.cookie_size == 88
    assert [e.typecode for e in archive.entries] == ["m", "s", "z", "b", "x", "o"]
    assert [p.version for p in bundle.pyz] == [HOST]
    assert [(e.name, e.kind) for e in bundle.pyz[0].entries] == [
        ("app", "package"),
        ("app.crypto", "module"),
        ("notes", "data"),
    ]
    modules = list(bundle.modules())
    assert [(m.name, m.kind, m.container) for m in modules] == [
        ("struct", "module", "carchive"),
        ("main", "script", "carchive"),
        ("app", "package", "PYZ-00.pyz"),
        ("app.crypto", "module", "PYZ-00.pyz"),
    ]
    for module in modules:
        assert read_pyc(module.pyc).header.version == HOST
    crypto = next(m for m in modules if m.name == "app.crypto")
    facts = code_facts(read_pyc(crypto.pyc).code, crypto.name)
    assert [f["callee"] for f in facts] == ["hashlib.sha3_256"]
    files = list(bundle.files())
    assert [(f.name, f.typecode, f.data[:4]) for f in files] == [
        ("libcrypto.so.3", "b", b"\x7fELF"),
        ("certifi/cacert.pem", "x", b"----"),
    ]
    assert bundle.problems == []
    assert not bundle.encrypted


def test_old_cookie_and_old_pyver() -> None:
    data = carchive([("main", "s", SCRIPT, True)], pyver=HOST_PYVER, old_cookie=True)
    bundle = read_bundle(data)
    assert bundle is not None and bundle.archive.cookie_size == 24
    assert bundle.archive.python_library == ""
    (module,) = bundle.modules()
    assert module.pyc[:4] == magic_bytes(final_magic(HOST))
    old = carchive([("main", "s", b"c", False)], pyver=27, old_cookie=True)
    bundle = read_bundle(old)
    assert bundle is not None and bundle.archive.python_version == (2, 7)
    (module,) = bundle.modules()
    assert module.pyc[:4] == magic_bytes(62211)


def test_unknown_version_and_bad_entries_become_problems() -> None:
    data = carchive(
        [("main", "s", SCRIPT, True), ("PYZ-00.pyz", "z", b"not a pyz", False)], pyver=5
    )
    bundle = read_bundle(data)
    assert bundle is not None and bundle.archive.python_version is None
    assert list(bundle.modules()) == []
    assert any("PYZ-00.pyz" in p for p in bundle.problems)
    assert any("unknown" in p for p in bundle.problems)
    data = carchive([("main", "s", SCRIPT, True)], pyver=999)
    bundle = read_bundle(data)
    assert bundle is not None and list(bundle.modules()) == []


def test_encrypted_or_corrupt_pyz_entries() -> None:
    blob = bytearray(pyz(MAGIC, {"secret": (0, MODULE)}))
    blob[13:20] = b"\x00" * 7  # break the zlib stream of the one entry
    data = carchive(
        [("pyimod00_crypto_key", "m", BOOT, True), ("PYZ-00.pyz", "z", bytes(blob), False)],
        pyver=HOST_PYVER,
    )
    bundle = read_bundle(data)
    assert bundle is not None
    names = [m.name for m in bundle.modules()]
    assert names == ["pyimod00_crypto_key"]
    assert bundle.encrypted
    assert any("encrypted PYZ?" in p for p in bundle.problems)


def test_dict_toc_and_bytes_names() -> None:
    blob = pyz(MAGIC, {"a": (0, MODULE)}, as_dict=True)
    assert [e.name for e in read_pyz(blob).entries] == ["a"]
    bytes_name = blob.replace(b"u\x01\x00\x00\x00a", b"s\x01\x00\x00\x00a")
    assert [e.name for e in read_pyz(bytes_name).entries] == ["a"]


@pytest.mark.parametrize(
    "blob",
    [
        b"PYZ\0",
        b"ZIP\0" + MAGIC + b"\0\0\0\x0c",
        b"PYZ\0" + magic_bytes(62211) + b"\0\0\0\x0c",
        b"PYZ\0" + MAGIC + b"\0\0\0\x05",
        b"PYZ\0" + MAGIC + b"\0\0\0\x0c" + b"i\x01\x00\x00\x00",
        b"PYZ\0" + MAGIC + b"\0\0\0\x0c" + b"[\x01\x00\x00\x00i\x01\x00\x00\x00",
        b"PYZ\0" + MAGIC + b"\0\0\0\x0c" + b"[\x01\x00\x00\x00(\x02\x00\x00\x00i\x01\x00\x00\x00N",
        b"PYZ\0"
        + MAGIC
        + b"\0\0\0\x0c"
        + b"[\x01\x00\x00\x00(\x02\x00\x00\x00z\x01a(\x03\x00\x00\x00"
        + b"i\x00\x00\x00\x00i\x00\x10\x00\x00i\x05\x00\x00\x00",
    ],
    ids=[
        "short",
        "bad magic",
        "python 2",
        "toc offset",
        "toc not a list",
        "item not a pair",
        "record not a tuple",
        "entry out of bounds",
    ],
)
def test_bad_pyz(blob: bytes) -> None:
    with pytest.raises(PythonFormatError):
        read_pyz(blob)


def test_inflate_limits() -> None:
    packed = zlib.compress(b"a" * 1000)
    assert inflate(packed, 1000, 1000) == b"a" * 1000
    with pytest.raises(PythonFormatError, match="beyond"):
        inflate(packed, 999)
    with pytest.raises(PythonFormatError, match="truncated"):
        inflate(packed[:-6], 2000)
    with pytest.raises(PythonFormatError, match="TOC says"):
        inflate(packed, 2000, 5)
    with pytest.raises(PythonFormatError, match="bad zlib"):
        inflate(b"not zlib", 100)
    entry = read_pyz(pyz(MAGIC, {"a": (0, MODULE)})).entries[0]
    with pytest.raises(PythonFormatError, match="encrypted"):
        read_pyz_entry(pyz(MAGIC, {"a": (0, MODULE)}), entry, Limits(max_entry=10))


def test_truncated_toc_entry() -> None:
    data = bytearray(carchive([("a", "x", b"1", False), ("b", "x", b"2", False)]))
    archive = find_carchive(bytes(data))
    assert archive is not None
    length = struct.unpack_from("!I", data, archive.cookie_offset + 16)[0]
    struct.pack_into("!I", data, archive.cookie_offset + 16, length - 5)
    assert find_carchive(bytes(data)) is None


def test_entry_size_limit_is_a_problem() -> None:
    bundle = read_bundle(_bundle_bytes(), Limits(max_entry=12))
    assert bundle is not None
    list(bundle.modules())
    list(bundle.files())
    assert any("exceeds" in p for p in bundle.problems)


def test_no_archive_or_only_the_bootloader_constant() -> None:
    assert read_bundle(b"\x7fELF plain program") is None
    assert find_carchive(b"prefix " + COOKIE_MAGIC + b" not a cookie") is None
    assert find_carchive(COOKIE * 40, Limits(max_cookie_candidates=3)) is None


def _corrupt_toc(data: bytes, field: int, value: int) -> bytes:
    """Overwrite one `!IIIIBc` field of the first TOC entry."""
    archive = find_carchive(data)
    assert archive is not None
    toc_start = archive.start + struct.unpack_from("!I", data, archive.cookie_offset + 12)[0]
    out = bytearray(data)
    if field < 4:
        struct.pack_into("!I", out, toc_start + 4 * field, value)
    else:
        out[toc_start + 16] = value
    return bytes(out)


@pytest.mark.parametrize(
    ("field", "value"),
    [(0, 5), (0, 10_000), (1, 10_000_000), (2, 10_000_000), (4, 7)],
    ids=["entry too small", "entry too long", "offset", "stored size", "flag"],
)
def test_corrupt_toc_entries_are_rejected(field: int, value: int) -> None:
    data = carchive([("main", "s", SCRIPT, True), ("x", "x", b"data", False)])
    assert find_carchive(_corrupt_toc(data, field, value)) is None


def test_toc_limits_and_cookie_checks() -> None:
    data = carchive([("a", "x", b"1", False), ("b", "x", b"2", False)])
    assert find_carchive(data, Limits(max_entries=1)) is None
    library = carchive([("a", "x", b"1", False)], library=b"\x01\x02")
    assert find_carchive(library) is None  # a library name must be printable ASCII


def test_boot_library_zip_is_the_runtimes_not_scanned() -> None:
    """`base_library.zip` (the interpreter's boot stdlib) is no member: as one it went to the jar
    reader and showed as a class parse failure (yt-dlp, mitmproxy releases)."""
    from cbom_binary_scanner._internal.ingest.python_bundle import BOOT_LIBRARY, pyinstaller_parts

    data = carchive(
        [
            ("main", "s", SCRIPT, True),
            (BOOT_LIBRARY, "x", b"PK\x05\x06" + bytes(18), False),
            ("certifi/cacert.pem", "x", b"-----BEGIN CERTIFICATE-----", False),
        ],
        pyver=HOST_PYVER,
    )
    parts = pyinstaller_parts(data)
    assert parts is not None
    assert BOOT_LIBRARY not in [p.name for p in parts.parts]
    assert "certifi/cacert.pem" in [p.name for p in parts.parts]
    assert f"{BOOT_LIBRARY} (the interpreter's boot standard library) not scanned" in parts.detail
