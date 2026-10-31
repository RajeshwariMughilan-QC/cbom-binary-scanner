"""Mach-O linked libraries and imported symbols (counterpart of `binary_image` for ELF/PE).

Uses LIEF rather than a hand-written parser; Mach-O load commands are harder
to parse safely than ELF section tables.

- `lief.MachO.parse()` always returns a `FatBinary`; libraries and imports
  are unioned across all slices.
- `lief` is a required dependency but may be missing in a no-deps install.
  It is imported lazily; check `lief_available()` and emit
  `MACHO_LIB_MISSING` if absent. ELF/PE then use the scanner's own reader.
"""

from __future__ import annotations

import importlib.util
import struct
from dataclasses import dataclass

# A defensive cap on how many architecture slices a fat binary's header is
# allowed to make us iterate — mirrors dispatch/router.py's own
# 1-30 plausible-fat-arch-count sanity check for the same magic bytes.
# LIEF's own parser is already bounds-checked against the real file size, but
# this project's standing rule is to bound every new scan/parse itself too,
# not solely trust an integrated library's own limits.
_MAX_ARCHITECTURE_SLICES = 30

# Exactly the magics dispatch/router.py already routes to NATIVE for
# Mach-O — duplicated narrowly (not imported, since router.py's are
# module-private) so metadata.py can decide *before* attempting a parse
# whether "lief isn't installed" is an honest, relevant gap for this
# specific file, rather than firing MACHO_LIB_MISSING on every ELF/PE file
# scanned just because lief happens to be absent.
_CAFEBABE = b"\xca\xfe\xba\xbe"
_MACHO_THIN_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
)
_FAT_ARCH_COUNT_MIN = 1
_FAT_ARCH_COUNT_MAX = 30


def looks_like_macho(data: bytes) -> bool:
    """True if `data` has a Mach-O magic (same check as `router.route`).

    Used only to decide whether `MACHO_LIB_MISSING` applies."""
    head = data[:8]
    if head[:4] == _CAFEBABE:
        if len(head) < 8:
            return False
        (nfat_arch,) = struct.unpack_from(">I", head, 4)
        return bool(_FAT_ARCH_COUNT_MIN <= nfat_arch <= _FAT_ARCH_COUNT_MAX)
    return head[:4] in _MACHO_THIN_MAGICS


@dataclass(frozen=True)
class MachOInfo:
    needed_libraries: tuple[str, ...]
    imported_symbols: tuple[str, ...]


def lief_available() -> bool:
    return importlib.util.find_spec("lief") is not None


def _symbol_name(raw: object) -> str | None:
    """LIEF symbol name as `str`; `bytes` are decoded with replacement."""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        return raw
    return None


def parse_macho(data: bytes) -> MachOInfo:
    """Linked libraries (`LC_LOAD_DYLIB` family) and imported symbols from Mach-O bytes.

    Returns an empty `MachOInfo` for non-Mach-O input or any LIEF error. The
    broad `except` is deliberate: a native parser's failures on hostile input
    are not fully predictable."""
    # Imported here, not at module scope, so this module remains importable
    # even when the optional `lief` dependency isn't installed — see the
    # module docstring and `lief_available`.
    import lief
    import lief.MachO

    lief.logging.disable()  # LIEF logs a message per failed parse attempt by default

    try:
        fat = lief.MachO.parse(data)
    except Exception:
        return MachOInfo((), ())

    if fat is None:
        return MachOInfo((), ())

    needed: list[str] = []
    imported: list[str] = []
    for index, binary in enumerate(fat):
        if index >= _MAX_ARCHITECTURE_SLICES:
            break
        for dylib in binary.libraries:
            # `binary.libraries` includes the dylib's own self-identifying
            # LC_ID_DYLIB entry alongside real LC_LOAD_DYLIB dependencies
            # (confirmed against a real linked fixture) — excluded here so
            # `needed_libraries` means "external dependency", the same
            # semantics as `ElfInfo.needed_libraries`'s DT_NEEDED entries,
            # which never include the ELF's own SONAME.
            if dylib.command is lief.MachO.DylibCommand.TYPE.ID_DYLIB:
                continue
            name = _symbol_name(dylib.name)
            if name is not None and name not in needed:
                needed.append(name)
        for symbol in binary.imported_symbols:
            name = _symbol_name(symbol.name)
            if name is not None and name not in imported:
                imported.append(name)

    return MachOInfo(tuple(needed), tuple(imported))
