"""Protector (VM-based obfuscator) detection — architecture doc §4/§16: when
a binary has been processed by a commercial protector like Themida or
VMProtect, its original logic is converted into a custom, randomly-generated
instruction set interpreted at runtime. No published technique reliably
recovers it. The correct response is to detect this, stop, and report
"protected, not analysable" — **not** run N2/N3/N3b/OID-scanning tiers
against it and emit low-confidence noise as if they'd learned something.

Detection here is signature-based, using section-name and string markers
that are **publicly documented** (the same class of signature tools like
Detect It Easy ship openly) — not proprietary reverse engineering of either
product performed in this project.

**Explicit, stated caveat, same honesty standard as `packer.py`'s
PyArmor/MPRESS gap:** this environment has no real Themida or VMProtect
samples to verify detection against (both are paid commercial tools).
Signatures are sourced from public documentation and tested only against
hand-built synthetic markers in `tests/_internal/native/test_protector.py`
— stated plainly here and in `docs/native-tiers.md`, not glossed over. The
**stop-policy** this module exists to trigger (see `_internal/pipeline.py`)
is independently verifiable regardless of detection accuracy: it's a
control-flow guarantee, not a claim about recall against real samples.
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
