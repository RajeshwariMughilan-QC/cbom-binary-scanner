"""Nuitka payload and constants (python/nuitka.py) and bundle extraction parts
(ingest/python_bundle.py), on bytes built here from the layout facts."""

from __future__ import annotations

import importlib.util
import itertools
import marshal
import struct

import pytest

from cbom_binary_scanner._internal.ingest.python_bundle import (
    NUITKA,
    PYINSTALLER,
    bundle_parts,
    iter_parts,
    module_from_path,
    module_path,
)
from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.nuitka import (
    ModuleConstants,
    candidates,
    find_constants,
    payload_entries,
)
from cbom_binary_scanner._internal.python.resolver import nuitka_evidence
from tests._internal.python.builders import carchive, pyz

zstandard = pytest.importorskip("zstandard")


def _entries(files: list[tuple[str, bytes]]) -> bytes:
    out = b""
    for name, data in files:
        out += name.encode() + b"\0" + b"\x00" + struct.pack("<Q", len(data)) + data
    return out + b"\0"


def _section(name: str, values: bytes, count: int) -> bytes:
    payload = struct.pack("<H", count) + values
    return name.encode() + b"\0" + struct.pack("<I", len(payload)) + payload


def _blob(sections: list[bytes], terminator: bool = True) -> bytes:
    body = b"".join(sections) + (
        b"\0" + struct.pack("<I", 0xFFFFFFFF) if terminator else b"junk\xff"
    )
    return b"prefix\0" + struct.pack("<Q", len(body)) + body


MAIN = _section(
    ".__main__",
    b"ahashlib\0apbkdf2_hmac\0usha256\0l\x08aAESGCM\0asecrets\0atoken_bytes\0T\x01uP-256\0",
    7,
)
BYTECODE = _section(".bytecode", b"\x00" * 8, 0)


def test_payload_compressed_and_stored() -> None:
    files = [("app.bin", b"\x7fELF program"), ("libpython3.12.so", b"\x7fELF lib")]
    packed = (
        b"\x7fELF stub" + b"KAY" + zstandard.ZstdCompressor().compress(_entries(files)) + b"tail"
    )
    entries = payload_entries(packed)
    assert entries is not None and [e.name for e in entries] == ["app.bin", "libpython3.12.so"]
    stored = b"\x7fELF stub KA_ORIGINAL_ARGV0\0" + b"KAX" + _entries(files)
    assert [e.data for e in payload_entries(stored) or []] == [b"\x7fELF program", b"\x7fELF lib"]
    parts = bundle_parts(packed)
    assert parts is not None and parts.kind == NUITKA and "2 files" in parts.detail
    assert [p.name for p, _ in iter_parts(parts)] == ["app.bin", "libpython3.12.so"]
    assert payload_entries(b"\x7fELF nothing here") is None


@pytest.mark.parametrize(
    "body",
    [
        b"a\0\x00" + struct.pack("<Q", 1) + b"x" + b"b" * 5000,  # next name not terminated
        b"app.bin\0\x00" + struct.pack("<Q", 1 << 40),  # out of bounds
        b"a\0\x00" + struct.pack("<Q", 1) + b"x" + b"b\0\x00\x01",  # truncated header
    ],
)
def test_bad_payloads(body: bytes) -> None:
    with pytest.raises(PythonFormatError):
        payload_entries(b"KAX" + body)
    assert bundle_parts(b"KAX" + body) is None  # never raises out of extraction


def test_payload_size_limit() -> None:
    packed = b"KAY" + zstandard.ZstdCompressor().compress(_entries([("a", b"x" * 1000)]))
    with pytest.raises(PythonFormatError, match="larger"):
        payload_entries(packed, limit=100)
    with pytest.raises(PythonFormatError, match="zstd"):
        payload_entries(b"KAY\x28\xb5\x2f\xfd broken frame")


def test_constants_blob_and_candidates() -> None:
    data = b"\x7fELF" + _blob([BYTECODE, _section("", b"", 0), MAIN, _section("x-preLoad", b"", 0)])
    modules = find_constants(data)
    assert modules is not None and [m.name for m in modules] == ["__main__"]
    main = modules[0]
    assert {"hashlib", "pbkdf2_hmac", "AESGCM"} <= main.identifiers
    assert "P-256" in main.texts and "sha256" in main.texts
    ids = itertools.count()
    found = nuitka_evidence(
        data, artifact_path="a", containment=("a",), next_id=lambda: str(next(ids))
    )
    assert found is not None
    names = {e.hypothesis.name for e in found[0]}  # type: ignore[union-attr]
    assert {"PBKDF2", "AES-GCM", "OS-RNG", "SHA-256", "P-256"} <= names
    assert "candidate" in found[1]
    assert find_constants(b"\x7fELF no blob") is None
    assert nuitka_evidence(b"plain", artifact_path="a", containment=(), next_id=lambda: "x") is None


def test_nuitka_2_blob_without_terminator() -> None:
    old_main = _section(".__main__", b"ahashlib\0asha384\0.", 2)
    data = _blob([BYTECODE + b"", _section("", b".", 0), old_main], terminator=False)
    modules = find_constants(data)
    assert modules is not None and modules[0].name == "__main__"
    assert find_constants(_blob([BYTECODE], terminator=False)) is None


@pytest.mark.parametrize(
    "ending",
    [
        b"\0\0" + b"\xff" * 12,  # Nuitka 4.3.5 standalone, CPython 3.12 / 3.13: a padded terminator
        b"\0" + b"\0" * 8 + b"\x01\0\0\0" + b"3",  # 4.3.5 on CPython 3.10: zero padding
    ],
    ids=["padded-terminator", "zero-padding"],
)
def test_nuitka_4_blob_endings(ending: bytes) -> None:
    """Seen in crypto-bench/studies/pyparams builds (2026-11-09): the blob ends after the last
    module's `.` with bytes that are not a section; an empty-named shared section comes first."""
    main = _section("__main__", b"ahashlib\0asha384\0.", 2)
    body = BYTECODE + _section("", b"y.", 1) + main + ending
    data = b"prefix\0" + struct.pack("<Q", len(body)) + body
    modules = find_constants(data)
    assert modules is not None and [m.name for m in modules] == ["__main__"]
    assert "sha384" in modules[0].identifiers


def test_candidate_rules() -> None:
    module = ModuleConstants("app", {"hashlib", "sha256", "SSLContext", "new"}, ["P-384"])
    symbols = {
        "hashlib.sha256": "SHA-256",
        "ssl.SSLContext": "TLS",
        "Crypto.Cipher.AES.new": "AES",
        "md5": "MD5",
    }
    found = candidates([module, ModuleConstants("Crypto.Cipher.AES", {"AES", "new"})], symbols,
                       {"p384": "P-384"}, skip=["Crypto"])  # fmt: skip
    assert {c.algorithm for c in found} == {"SHA-256", "TLS", "P-384"}


def test_pyinstaller_parts_and_module_paths() -> None:
    magic = importlib.util.MAGIC_NUMBER
    code = marshal.dumps(compile("import hashlib\n", "m", "exec"))
    data = carchive(
        [
            ("main", "s", code, True),
            ("PYZ-00.pyz", "z", pyz(magic, {"pkg": (1, code), "pkg.mod": (0, code)}), False),
            ("libcrypto.so.3", "b", b"\x7fELF", False),
        ]
    )
    parts = bundle_parts(data)
    assert parts is not None and parts.kind == PYINSTALLER
    assert [(p.name, p.module) for p in parts.parts] == [
        ("main.pyc", "main"),
        ("PYZ-00.pyz/pkg/__init__.pyc", "pkg"),
        ("PYZ-00.pyz/pkg/mod.pyc", "pkg.mod"),
        ("libcrypto.so.3", ""),
    ]
    assert "3 modules, 1 bundled files" in parts.detail
    assert module_path("a.b", "module") == "a/b.pyc"
    assert module_from_path("PYZ-00.pyz/a/b.pyc") == ("a.b", False)
    assert module_from_path("PYZ-00.pyz/a/__init__.pyc") == ("a", True)
    assert module_from_path("main.pyc") == ("main", False)
