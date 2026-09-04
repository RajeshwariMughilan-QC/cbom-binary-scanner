"""Packer detection (architecture doc §4/M0 Step 2): UPX only, for now.

UPX is compression, not obfuscation, and reversible (``upx -d``) — detecting
it matters because packed code defeats every other N-tier lens until
unpacked. This module only detects; actual decompression is M0's job
(architecture doc §4), not built yet (tracked in docs/ingestion.md's
backlog alongside ISO/RPM/.deb).

**PyArmor and MPRESS detection are not implemented here.** QDrishti has
detectors for both (confirmed by the requirements audit — a dedicated
regression test exists for a past MPRESS false positive), but this project
doesn't have QDrishti's actual detection logic to reference, and inventing
a new heuristic without a verified false-positive-free fixture to test it
against would contradict this project's own honesty standard more than
leaving the gap documented. Backlog item, not a silent one.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

_UPX_MAGIC = b"UPX!"
_UPX_SECTION_NAMES = (b"UPX0", b"UPX1", b"UPX2")


class PackerKind(Enum):
    UPX = "upx"


@dataclass(frozen=True)
class PackerDetection:
    kind: PackerKind
    evidence: str


def detect_packer(data: bytes) -> PackerDetection | None:
    if _UPX_MAGIC in data:
        return PackerDetection(PackerKind.UPX, evidence="UPX! magic string present")
    for section_name in _UPX_SECTION_NAMES:
        if section_name in data:
            return PackerDetection(
                PackerKind.UPX, evidence=f"{section_name.decode('ascii')} section name present"
            )
    return None
