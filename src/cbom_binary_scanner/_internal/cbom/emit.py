"""The public M8 entry point: `emit_cbom()`. Architecture doc §12: "Version
1.7 is current and 1.6 is still widely consumed, so we emit both, plus
internal JSON for our own platform."
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.cyclonedx_16 import to_cyclonedx_1_6
from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7
from cbom_binary_scanner._internal.result import ScanResult


@dataclass(frozen=True)
class CbomOutput:
    cyclonedx_1_6: dict[str, object]
    cyclonedx_1_7: dict[str, object]
    internal: dict[str, object]


def emit_cbom(
    result: ScanResult,
    *,
    serial_number: str | None = None,
    timestamp: str | None = None,
) -> CbomOutput:
    """`serial_number` (a bare UUID string) and `timestamp` (ISO-8601) can
    be injected by the caller for deterministic output (tests, reproducible
    builds); real values are generated when omitted — the same "caller owns
    it, but a sensible real default exists" pattern `scan_artifact` already
    uses for `temp_dir_factory`/`logger`."""
    resolved_serial = serial_number if serial_number is not None else str(uuid.uuid4())
    resolved_timestamp = timestamp if timestamp is not None else datetime.now(UTC).isoformat()
    doc = build_cbom_ir(result)
    cyclonedx_1_6 = to_cyclonedx_1_6(
        doc, serial_number=resolved_serial, timestamp=resolved_timestamp
    )
    cyclonedx_1_7 = to_cyclonedx_1_7(
        doc, serial_number=resolved_serial, timestamp=resolved_timestamp
    )
    return CbomOutput(
        cyclonedx_1_6=cyclonedx_1_6, cyclonedx_1_7=cyclonedx_1_7, internal=doc.to_dict()
    )
