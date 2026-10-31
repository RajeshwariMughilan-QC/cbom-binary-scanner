"""Detect VM-based protectors (Themida, VMProtect) (architecture doc §4, §16).

Protected code runs in a custom VM and cannot be recovered, so the pipeline
stops and reports "protected, not analysable" instead of emitting noise.

Signatures are publicly documented section and string markers (as in Detect
It Easy). No real samples were available (both are commercial); tests use
synthetic markers (`tests/_internal/native/test_protector.py`). The stop
policy in `pipeline.py` is tested independently.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

_VMPROTECT_SECTION_NAMES = (b".vmp0", b".vmp1", b".vmp2")
_THEMIDA_MARKERS = (b".themida", b"Themida", b"WinLicense")


class ProtectorKind(Enum):
    VMPROTECT = "vmprotect"
    THEMIDA = "themida"


@dataclass(frozen=True)
class ProtectorDetection:
    kind: ProtectorKind
    evidence: str


def detect_protector(data: bytes) -> ProtectorDetection | None:
    for section_name in _VMPROTECT_SECTION_NAMES:
        if section_name in data:
            return ProtectorDetection(
                ProtectorKind.VMPROTECT,
                evidence=f"{section_name.decode('ascii')} section name present",
            )
    for marker in _THEMIDA_MARKERS:
        if marker in data:
            return ProtectorDetection(
                ProtectorKind.THEMIDA, evidence=f"{marker.decode('ascii')!r} marker present"
            )
    return None
