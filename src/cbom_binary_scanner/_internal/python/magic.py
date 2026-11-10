"""CPython `.pyc` magic numbers -> interpreter line (dossier 0024, section 3.1).

The magic is a 2-byte little-endian number followed by `\\r\\n`; it changes with every
bytecode-incompatible change, pre-releases included, so the table maps every number CPython
ever listed (`tables_generated.MAGIC_VERSIONS`, from CPython's own history comment).

Decision 3 (2026-11-09): every 3.x magic is recognised; 3.0-3.15 are decoded (3.15 added
2026-11-09, user approved); 1.x / 2.x pycs are recognised and reported as unsupported.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from functools import cache

from cbom_binary_scanner._internal.python.tables_generated import MAGIC_VERSIONS

Version = tuple[int, int]

DECODED_VERSIONS: frozenset[Version] = frozenset((3, minor) for minor in range(16))


class MagicStatus(enum.Enum):
    DECODED = "decoded"  # 3.0-3.15: read by this package
    RECOGNISED = "recognised"  # a 3.x line newer than the decoded range
    PYTHON2 = "python2"  # 1.x / 2.x: unsupported (decision 3)


@dataclass(frozen=True)
class MagicInfo:
    magic: int
    version: Version
    status: MagicStatus


def magic_number(head: bytes) -> int | None:
    """The magic number of a pyc-shaped header (`xx xx 0d 0a`), whether known or not."""
    if len(head) < 4 or head[2:4] != b"\r\n":
        return None
    return int.from_bytes(head[:2], "little")


def classify(head: bytes) -> MagicInfo | None:
    """What the first four bytes say, or None if they are not a known CPython magic."""
    magic = magic_number(head)
    if magic is None or magic not in MAGIC_VERSIONS:
        return None
    version = MAGIC_VERSIONS[magic]
    if version[0] < 3:
        status = MagicStatus.PYTHON2
    elif version in DECODED_VERSIONS:
        status = MagicStatus.DECODED
    else:
        status = MagicStatus.RECOGNISED
    return MagicInfo(magic, version, status)


def version_of(magic: int) -> Version | None:
    return MAGIC_VERSIONS.get(magic)


@cache
def final_magic(version: Version) -> int:
    """The last magic number a line got (what its releases write); KeyError if unknown."""
    numbers = [m for m, v in MAGIC_VERSIONS.items() if v == version]
    if not numbers:
        raise KeyError(version)
    return max(numbers)


def magic_bytes(magic: int) -> bytes:
    return magic.to_bytes(2, "little") + b"\r\n"
