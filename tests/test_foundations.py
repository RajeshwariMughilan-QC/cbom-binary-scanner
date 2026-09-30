"""Phase 0 exit-criteria tests: import hygiene and injected-port conformance."""

from __future__ import annotations

import importlib
import io
import logging
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout

import cbom_binary_scanner
from cbom_binary_scanner._internal.ports import Logger, TempDirFactory


def test_public_surface_is_exactly_scan_observe_and_emit_cbom() -> None:
    """This is the mechanical check that nothing *else* got exposed by
    accident. The public surface is deliberately three entry points:
    `scan()` (raw analysis -> `ScanResult`), `emit_cbom()` (M8 —
    `ScanResult` -> an actual CycloneDX/internal CBOM document, the real
    deliverable everything upstream of M8 was building toward), and
    `observe()` (M6 — runtime observation of a caller-named workload,
    usable on its own as well as through `scan(dynamic=...)`), plus the
    typed dataclasses each one's signature needs.

    `observe` and its four types were added when M6 became end-to-end. Any
    further growth of this set should be as deliberate as that was — an
    entry point a caller genuinely needs, not an internal type that leaked
    out because it was convenient to import."""
    assert set(cbom_binary_scanner.__all__) == {
        "scan",
        "ScanResult",
        "ExtractLimits",
        "emit_cbom",
        "CbomOutput",
        "observe",
        "ObservationRequest",
        "DynamicObservation",
        "DynamicRunSummary",
        "HostCapabilities",
        "EngineCapability",
        "HostCapabilitiesManifest",
        "get_host_capabilities_manifest",
    }
    assert callable(cbom_binary_scanner.scan)
    assert callable(cbom_binary_scanner.emit_cbom)
    assert callable(cbom_binary_scanner.observe)
    assert callable(cbom_binary_scanner.get_host_capabilities_manifest)


def test_importing_package_has_no_side_effects() -> None:
    for name in [m for m in sys.modules if m.startswith("cbom_binary_scanner")]:
        del sys.modules[name]

    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        importlib.import_module("cbom_binary_scanner")

    assert out.getvalue() == ""
    assert err.getvalue() == ""


def test_stdlib_logging_logger_satisfies_logger_protocol() -> None:
    logger = logging.getLogger("cbom_binary_scanner.test")
    assert isinstance(logger, Logger)


def test_stdlib_temporary_directory_class_satisfies_temp_dir_factory() -> None:
    factory: TempDirFactory = tempfile.TemporaryDirectory
    with factory() as path:
        assert isinstance(path, str)
        assert path
