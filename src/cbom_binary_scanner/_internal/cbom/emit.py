"""Public M8 entry point: `emit_cbom()`, producing CycloneDX 1.7, 1.6 and internal JSON."""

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
    """Emit the CBOM for `result`.

    Pass `serial_number` (bare UUID) and `timestamp` (ISO-8601) for deterministic
    output; otherwise they are generated."""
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
