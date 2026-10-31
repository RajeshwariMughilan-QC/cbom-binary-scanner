"""Packer detection (architecture doc §4): UPX only.

Packed code hides everything from the other native tiers. This module only
detects; `unpack.py` decompresses.

PyArmor and MPRESS are not detected: without QDrishti's logic or a verified
fixture, a new heuristic risks false positives. Tracked in the backlog.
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
