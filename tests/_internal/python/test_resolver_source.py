"""Python facts -> rules -> evidence (python/resolver.py), scripts (python/source.py) and the
per-file entry point (python/analyze.py)."""

from __future__ import annotations

import importlib.util
import itertools
import marshal
import sys
from collections.abc import Callable

import pytest

from cbom_binary_scanner._internal.evidence import CoverageFlag, EvidenceRecord
from cbom_binary_scanner._internal.params.apply import ParamFinding
from cbom_binary_scanner._internal.python.analyze import analyze_python_file, module_name
from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.magic import final_magic, magic_bytes
from cbom_binary_scanner._internal.python.marshal_reader import load_code
from cbom_binary_scanner._internal.python.resolver import (
    analyze_code,
    identify,
    is_provider_internal,
)
from cbom_binary_scanner._internal.python.source import (
    classify_source,
    compile_source,
    has_shebang,
)

HOST = (sys.version_info[0], sys.version_info[1])

APP = b"""
import hashlib, ssl
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
def main():
    hashlib.pbkdf2_hmac("sha256", b"pw", b"saltsalt", 600000)
    Cipher(algorithms.AES(b"k" * 32), modes.GCM(b"n" * 12))
    AESGCM.generate_key(bit_length=256)
    ec.generate_private_key(ec.SECP384R1())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
"""


def _name(record: EvidenceRecord) -> str:
    return str(getattr(record.hypothesis, "name", ""))


def _ids() -> Callable[[], str]:
    counter = itertools.count()
    return lambda: f"t-{next(counter)}"


def _evidence(source: bytes, module: str = "app", **kw: object) -> dict[str, EvidenceRecord]:
    code = compile_source(source, "app.py")
    result = analyze_code(
        code,
        module,
        unit="app.py",
        artifact_path="a",
        containment=("a",),
        next_id=_ids(),
        **kw,  # type: ignore[arg-type]
    )
    return {_name(e): e for e in result.evidence}


def test_evidence_from_rules() -> None:
    found = _evidence(APP)
    assert found["PBKDF2"].parameters.hash_algorithm == "SHA-256"
    aes = found["AES"]
    assert (aes.parameters.mode, aes.parameters.key_size) == ("GCM", 256)
    assert found["EC"].parameters.curve == "P-384"
    assert "TLSv1.2" in found
    assert found["PBKDF2"].location.line == 7
    assert found["PBKDF2"].location.function == "app:main"


def test_inner_objects_are_absorbed() -> None:
    code = b"from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
    code += b"Cipher(algorithms.AES(b'k' * 16), modes.ECB())\n"
    found = _evidence(code)
    assert list(found) == ["AES"]
    aes = found["AES"]
    assert (aes.parameters.mode, aes.parameters.key_size) == ("ECB", 128)


def test_provider_internal_and_bundled_stdlib_are_skipped() -> None:
    assert is_provider_internal("cryptography.hazmat.primitives.kdf.pbkdf2")
    assert not is_provider_internal("botocore.auth")
    code = compile_source(APP, "x.py")
    skipped = analyze_code(code, "Crypto.Cipher.AES", unit="u", artifact_path="a",
                           containment=(), next_id=_ids())  # fmt: skip
    assert skipped.skipped and not skipped.evidence
    runtime = analyze_code(code, "uuid", unit="u", artifact_path="a", containment=(),
                           next_id=_ids(), bundled=True)  # fmt: skip
    assert "standard library" in runtime.skipped
    loose = analyze_code(code, "uuid", unit="u", artifact_path="a", containment=(), next_id=_ids())
    assert loose.evidence


def _finding(
    field: str, values: tuple[object, ...], algorithm: str, unit: str = ""
) -> ParamFinding:
    return ParamFinding("r", "o", "s", "c", "1", algorithm, "", field, values, unit, "argument")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ([_finding("algorithm", ("AES-256-GCM",), "AES-256-GCM")], ("AES", 256, "GCM")),
        ([_finding("key_size", (16,), "AES-GCM", "bytes")], ("AES", 128, "GCM")),
        ([_finding("curve", ("Ed25519",), "EC")], ("Ed25519", None, None)),
        ([_finding("tls_versions", ("SSL 3.0",), "TLS")], ("SSLv3", None, None)),
        ([_finding("tls_versions", ("TLS 1.0", "TLS 1.2"), "TLS")], ("TLS", None, None)),
    ],
)
def test_identify(group: list[ParamFinding], expected: tuple[object, ...]) -> None:
    found = identify(group)
    assert found is not None
    name, parameters = found
    assert (name, parameters.key_size, parameters.mode) == expected


def test_identify_needs_an_algorithm() -> None:
    assert identify([_finding("mode", ("GCM",), "")]) is None


def test_source_classification() -> None:
    assert has_shebang(b"#!/usr/bin/env python3\nprint(1)\n")
    assert classify_source(b"#!/usr/bin/python\nprint(1)\n", "tool").code is not None
    assert classify_source(b"import os\n", "noext").code is not None
    assert not classify_source(b"hello\n", "README").is_python  # compiles, but is not code
    assert not classify_source(b"\x00\x01binary", "x.py").is_python
    assert not classify_source(b"", "x.py").is_python
    broken = classify_source(b"print 'python 2'\n", "old.py")
    assert broken.is_python and broken.code is None and "compile" in broken.error
    assert not classify_source(b"def (:\n", "notes.txt").is_python
    assert not classify_source("café = 1\n".encode("latin-1"), "x.py").is_python
    with pytest.raises(PythonFormatError):
        compile_source(b"\x00", "x.py")


def test_module_names() -> None:
    assert module_name("pkg/__pycache__/mod.cpython-312.pyc") == ("mod", False)
    assert module_name("pkg/__init__.py") == ("pkg", True)
    assert module_name("__init__.py") == ("", True)
    assert module_name("") == ("", False)


def test_analyze_python_file_forms() -> None:
    ids = _ids()
    pyc = importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(compile(APP, "app.py", "exec"))
    result = analyze_python_file(
        pyc,
        member="app.pyc",
        module="",
        is_package=False,
        bundled=False,
        artifact_path="a",
        containment=("a", "app.pyc"),
        next_id=ids,
    )
    assert {_name(e) for e in result.evidence} >= {"PBKDF2", "AES"}
    assert result.reports and result.reports[0].language == "python"
    script = analyze_python_file(
        APP,
        member="app.py",
        module="",
        is_package=False,
        bundled=False,
        artifact_path="a",
        containment=("a",),
        next_id=ids,
    )
    assert str(script.evidence[0].detection_method).startswith("python-source:")

    def flags(data: bytes) -> set[CoverageFlag]:
        r = analyze_python_file(
            data,
            member="x.pyc",
            module="m",
            is_package=False,
            bundled=False,
            artifact_path="a",
            containment=("a",),
            next_id=ids,
        )
        return {c.flag for c in r.coverage}

    assert flags(magic_bytes(62211) + bytes(4) + b"N") == {CoverageFlag.PYTHON_UNSUPPORTED_VERSION}
    assert flags(magic_bytes(final_magic(HOST)) + bytes(12) + b"\x01") == {
        CoverageFlag.PYTHON_PARSE_FAILED
    }
    assert flags(b"print 'x'\n") == {CoverageFlag.PYTHON_PARSE_FAILED}
    bad_names = (
        magic_bytes(final_magic(HOST))
        + bytes(12)
        + marshal.dumps(compile("import x\n", "x", "exec").replace(co_names=()))
    )
    assert flags(bad_names) == {CoverageFlag.PYTHON_PARSE_FAILED}


def test_loaded_code_is_ours() -> None:
    code = load_code(marshal.dumps(compile("1", "x", "exec")), HOST)
    assert code.version == HOST
