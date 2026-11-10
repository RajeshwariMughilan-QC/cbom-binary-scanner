"""Python artifacts through the whole scan (dossier 0024): routing, PyInstaller extraction,
call sites in ScanResult.parameters, runtime-provided marking, the CBOM usage."""

from __future__ import annotations

import importlib.util
import logging
import marshal
import tempfile
from pathlib import Path

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import usage_of
from cbom_binary_scanner._internal.dispatch.router import AnalyzerTarget, route
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    EvidenceType,
    Location,
    ProvidedBy,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.ingest.extract import extract_recursive
from cbom_binary_scanner._internal.pipeline import _runtime_provided
from tests._internal.python.builders import carchive, pyz

_LOGGER = logging.getLogger("test")
MAGIC = importlib.util.MAGIC_NUMBER
APP = b"import hashlib\nfrom Crypto.Cipher import AES\n"
APP += b"def main():\n    hashlib.pbkdf2_hmac('sha256', b'pw', b'saltsalt', 600000)\n"
APP += b"    AES.new(b'k' * 16, AES.MODE_GCM)\n"


def _scan(path: Path) -> cbom_binary_scanner.ScanResult:
    return cbom_binary_scanner.scan(
        path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )


def test_routing(tmp_path: Path) -> None:
    pyc = tmp_path / "x.pyc"
    pyc.write_bytes(MAGIC + bytes(12) + marshal.dumps(compile(APP, "x", "exec")))
    assert route(pyc).targets == (AnalyzerTarget.MANAGED_PYTHON,)
    script = tmp_path / "tool"
    script.write_bytes(b"#!/usr/bin/env python3\nprint(1)\n")
    assert route(script).targets == (AnalyzerTarget.MANAGED_PYTHON,)
    notes = tmp_path / "notes.txt"
    notes.write_bytes(b"hello\n")
    assert route(notes).targets == ()


def test_script_and_pyc_call_sites(tmp_path: Path) -> None:
    script = tmp_path / "app.py"
    script.write_bytes(APP)
    result = _scan(script)
    names = {e.hypothesis.name for e in result.evidence}  # type: ignore[union-attr]
    assert {"PBKDF2", "AES"} <= names
    assert any(r.language == "python" and r.findings for r in result.parameters)
    py2 = tmp_path / "old.pyc"
    py2.write_bytes(b"\x03\xf3\r\n" + bytes(4) + b"N")
    flags = {c.flag for c in _scan(py2).coverage}
    assert CoverageFlag.PYTHON_UNSUPPORTED_VERSION in flags


def _bundle(tmp_path: Path) -> Path:
    module = marshal.dumps(compile(APP, "app.py", "exec"))
    runtime = marshal.dumps(compile("import hashlib\nhashlib.md5(b'x')\n", "uuid.py", "exec"))
    archive = pyz(MAGIC, {"uuid": (0, runtime)})
    exe = tmp_path / "app"
    exe.write_bytes(
        carchive(
            [
                ("app", "s", module, True),
                ("PYZ-00.pyz", "z", archive, False),
                ("libssl.so.3", "b", b"\x7fELF" + bytes(60) + b"AES_encrypt\0", True),
            ],
            prefix=b"\x7fELF" + bytes(60) + b"MEI\014\013\012\013\016 bootloader\0",
        )
    )
    return exe


def test_pyinstaller_extraction_marks_parts(tmp_path: Path) -> None:
    exe = _bundle(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    extraction = extract_recursive(exe, "app", out)
    by_name = {f.containment.as_tuple()[-1]: f for f in extraction.files}
    assert by_name["app"].runtime == "pyinstaller"
    assert by_name["app.pyc"].module == "app"
    assert by_name["PYZ-00.pyz/uuid.pyc"].module == "uuid"
    assert by_name["libssl.so.3"].runtime == "pyinstaller"
    assert CoverageFlag.PYTHON_BUNDLE in {c.flag for c in extraction.coverage}


def test_pyinstaller_scan(tmp_path: Path) -> None:
    result = _scan(_bundle(tmp_path))
    app = [e for e in result.evidence if e.location.file == "app"]
    assert {e.hypothesis.name for e in app} >= {"PBKDF2", "AES"}  # type: ignore[union-attr]
    assert not any(e.location.file == "uuid" for e in result.evidence)  # the bundled stdlib
    native = [e for e in result.evidence if e.producer_module != "M2"]
    assert all(e.provided_by is not None and e.provided_by.scope == "runtime" for e in native)


def _record(provided_by: ProvidedBy | None = None) -> object:
    return build_algorithm_evidence(
        evidence_id="e",
        artifact_path="a",
        containment_chain=("a",),
        location=Location(),
        algorithm=SpecificAlgorithm(name="AES"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N3_CONSTANTS,
        confidence=0.5,  # type: ignore[arg-type]
        provided_by=provided_by,
    )


def test_runtime_marking_and_usage() -> None:
    plain, library = _record(), _record(ProvidedBy(name="OpenSSL", ecosystem="c"))
    marked = _runtime_provided([plain, library], "nuitka")  # type: ignore[list-item]
    assert [r.provided_by.scope for r in marked] == ["runtime", "runtime"]  # type: ignore[union-attr]
    assert marked[1].provided_by.name == "OpenSSL"  # type: ignore[union-attr]
    usage, basis = usage_of(marked[0])
    assert usage == "runtime-provided" and "Nuitka" in basis
