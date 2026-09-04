"""Gap-closure roadmap Phase 2 — Mach-O (macOS/iOS native binary) linked-
library and imported-symbol extraction, the Mach-O analogue of `elf.py`'s
`parse_elf`/`pe_imports.py`'s `parse_pe_imports`.

Built on `LIEF` (Apache-2.0, real in-process Python bindings, confirmed
installed with a `py.typed` marker and full `.pyi` stubs — no mypy override
needed) rather than a hand-rolled Mach-O struct parser: Mach-O's load-command
stream (fat-header + per-architecture `mach_header`/`LC_LOAD_DYLIB`/symbol
table) is materially more involved to parse correctly and safely than ELF's
flat section-header table, and LIEF is exactly the kind of in-process,
license-clean, actively-maintained library this project prefers to integrate
for parsing while keeping crypto-evidence semantics its own (the same split
Phase 1 used for `androguard`/DEX).

**Fat vs. thin binaries.** `lief.MachO.parse()` always returns a `FatBinary`
— even a thin (single-architecture) Mach-O file — wrapping one or more
architecture slices (`Binary`). This module unions `libraries`/
`imported_symbols` across every slice rather than picking one, since a fat
binary's different architecture slices can plausibly link different sets of
libraries (though in practice they usually agree) — never guessing which
slice is "the real one".

**Optional dependency.** `lief` (the `macho` extra) is not always installed.
Callers must check :func:`lief_available` first and emit
`CoverageFlag.MACHO_LIB_MISSING` rather than calling :func:`parse_macho` —
mirrors `dex_resolver.py`'s `androguard_available()` degrade pattern, and
this module never imports `lief` at module scope so importing it never fails
just because the extra isn't installed.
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
    """Same magic-byte check `dispatch/router.py`'s `route()` already uses
    to send Mach-O files to the native pipeline — used here only to decide
    whether `MACHO_LIB_MISSING` is a relevant, honest flag for a given
    file, never to make routing decisions of its own."""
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
    """LIEF's `Symbol.name` is typed `str | bytes` (a name that isn't valid
    UTF-8 comes back as raw bytes) — normalize to `str`, never raising on
    undecodable bytes, matching `elf.py`'s own `errors="replace"` policy."""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        return raw
    return None


def parse_macho(data: bytes) -> MachOInfo:
    """Extracts `LC_LOAD_DYLIB`-family linked-library names and imported
    (undefined) symbol names from Mach-O bytes. Returns an empty
    `MachOInfo` — never raises — for non-Mach-O input, a Mach-O file LIEF
    can't parse, or any unexpected error from the underlying binding, the
    same "hostile input degrades honestly, never crashes" contract every
    other native/archive parser in this project follows (see
    `ingest/extract.py`'s `except Exception` guards around `rpmfile`/
    `pycdlib` for the identical reasoning: a compiled third-party parsing
    library's exception surface against adversarial bytes isn't fully in
    this project's control, so the guard is intentionally broad)."""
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
