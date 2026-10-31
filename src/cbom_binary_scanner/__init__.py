"""CBOM Binary Scanner public API.

Supported: `scan`, `ScanResult`, `ExtractLimits`. Everything under `_internal`
is unstable (see docs/decisions/0001-phase-plan.md).

Importing has no side effects. The caller supplies the `Logger` and
`TempDirFactory` (see `_internal/ports.py`).
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.cbom.emit import CbomOutput, emit_cbom
from cbom_binary_scanner._internal.composition.capabilities import (
    EngineCapability,
    HostCapabilitiesManifest,
    get_host_capabilities_manifest,
)
from cbom_binary_scanner._internal.dynamic.observe import DynamicObservation, observe
from cbom_binary_scanner._internal.dynamic.plan import HostCapabilities, ObservationRequest
from cbom_binary_scanner._internal.dynamic.summary import DynamicRunSummary
from cbom_binary_scanner._internal.ingest.extract import ExtractLimits
from cbom_binary_scanner._internal.pipeline import scan_artifact
from cbom_binary_scanner._internal.ports import Logger, TempDirFactory
from cbom_binary_scanner._internal.result import ScanResult

__all__ = [
    "CbomOutput",
    "DynamicObservation",
    "DynamicRunSummary",
    "EngineCapability",
    "ExtractLimits",
    "HostCapabilities",
    "HostCapabilitiesManifest",
    "ObservationRequest",
    "ScanResult",
    "emit_cbom",
    "get_host_capabilities_manifest",
    "observe",
    "scan",
]

__version__ = "0.1.0"


def scan(
    path: Path,
    *,
    logger: Logger,
    temp_dir_factory: TempDirFactory,
    limits: ExtractLimits | None = None,
    dynamic: ObservationRequest | bool | None = None,
) -> ScanResult:
    """Scan one artifact and return everything found.

    Extracts archives recursively, routes each file by content, and runs the
    native, managed, config and composition analyzers. Anything that could not
    be analysed is recorded as a coverage flag.

    :param path: artifact to scan.
    :param logger: caller's logger (`_internal.ports.Logger`).
    :param temp_dir_factory: scratch-directory factory, e.g. `tempfile.TemporaryDirectory`.
    :param limits: extraction bounds; defaults to `ExtractLimits()`.
    :param dynamic: opt-in runtime observation (M6). `None` (default) launches
        nothing. Otherwise the caller's workload runs in the sandbox and observed
        calls are added as `RUNTIME_OBSERVED` evidence; `ScanResult.dynamic`
        reports the run. The command always comes from the caller.
    """
    return scan_artifact(
        path,
        logger=logger,
        temp_dir_factory=temp_dir_factory,
        limits=limits,
        dynamic=dynamic,
    )
