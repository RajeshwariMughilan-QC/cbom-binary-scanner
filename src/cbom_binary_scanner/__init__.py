"""CBOM Binary Scanner — public package surface.

The only supported entry point is :func:`scan`, plus the two typed
dataclasses needed to call it (:class:`ScanResult`, its return type, and
:class:`ExtractLimits`, an optional parameter type). Everything else lives
under ``cbom_binary_scanner._internal`` and carries no stability guarantee
— see the integration contract in ``docs/decisions/0001-phase-plan.md``.

Importing this package has no side effects: no global state, no
import-time I/O. ``scan()`` takes an injected ``Logger`` and
``TempDirFactory`` (see ``_internal/ports.py``) rather than constructing
its own — the caller owns logging and scratch-directory policy.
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
    """Scans a single input artifact and returns everything found.

    Recursively extracts archives, routes each file to the appropriate
    analyzer(s) by content, and runs every native-tier producer built so
    far (N2 metadata, N3 constants, N3b bignum constants, OID scanning),
    honoring protector-detection stop and packer unpack-and-rescan along
    the way. Managed-code files (JVM/.NET) are analyzed for crypto call
    sites, reflection and native delegation; when nothing resolves, this
    is recorded as an explicit coverage flag on the result, never
    silently dropped.

    :param path: the input artifact to scan.
    :param logger: caller-supplied logger (see ``_internal.ports.Logger``)
        — this package does no logging configuration of its own.
    :param temp_dir_factory: caller-supplied scratch-directory factory
        (see ``_internal.ports.TempDirFactory``) — e.g. ``tempfile.
        TemporaryDirectory`` (the class itself, not an instance).
    :param limits: extraction bounds (depth, size, file count); defaults
        to :class:`ExtractLimits`'s own defaults if omitted.
    :param dynamic: opt-in runtime observation (M6). Omitted or ``None``
        means no process is ever launched and the result is purely static —
        the default. When supplied, the named workload is run under the
        sandbox after static analysis, and what it was observed to invoke
        joins the static findings as ``RUNTIME_OBSERVED`` evidence, with
        :attr:`ScanResult.dynamic` reporting how that run went. This scanner
        never invents a command to run: the request carries the caller's own
        (see :class:`ObservationRequest`).
    """
    return scan_artifact(
        path,
        logger=logger,
        temp_dir_factory=temp_dir_factory,
        limits=limits,
        dynamic=dynamic,
    )
