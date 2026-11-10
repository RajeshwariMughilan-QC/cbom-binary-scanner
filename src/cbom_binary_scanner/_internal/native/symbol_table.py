"""Names from a binary's own symbol tables, for scan-time attribution (W1b P3).

Read only from structured tables: `ar` index or member `.symtab`; ELF
`.symtab` and `.dynsym` (imports count: importing `EVP_aes_128_cbc` is using
AES); PE import/export names; Mach-O imports. Never free strings, which
caused every false attribution W1 found.

Bounds-checked; bad input gives fewer names, never raises.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.native.ar_archive import (
    archive_members,
    is_archive,
    read_symbols,
)
from cbom_binary_scanner._internal.native.binary_image import (
    BinaryImage,
    ImageFormat,
    SymbolKind,
    read_image,
)
from cbom_binary_scanner._internal.native.macho import lief_available, looks_like_macho, parse_macho


@dataclass(frozen=True)
class SymbolTable:
    names: frozenset[str]
    source: str  # which table(s) produced them: "archive", "elf", "pe", "macho", "none"


def symbol_table(data: bytes) -> SymbolTable:
    if is_archive(data):
        # The archive index lists only globals; each member's `.symtab` also
        # holds its static functions (wolfSSL's `RsaPad_OAEP`), which are as
        # much real code names as any export.
        archived = set(read_symbols(data).names)
        for member in archive_members(data):
            if not member.is_special:
                archived.update(image_names(read_image(data, member.start, member.size)))
        return SymbolTable(frozenset(archived), "archive" if archived else "none")
    image = read_image(data)
    if image is not None:
        names = image_names(image)
        return SymbolTable(names, image.format.value if names else "none")
    if looks_like_macho(data) and lief_available():
        names = frozenset(parse_macho(data).imported_symbols)
        return SymbolTable(names, "macho" if names else "none")
    return SymbolTable(frozenset(), "none")


def image_names(image: BinaryImage | None) -> frozenset[str]:
    """Symbol names of one image.

    ELF: named `.symtab` and `.dynsym` entries (stripped objects keep `.dynsym`), not source
    file (`aes_encrypt_function_name_decoy.c`) or section entries: they name no code.
    PE: import and export names."""
    if image is None:
        return frozenset()
    if image.format is ImageFormat.ELF:
        return frozenset(
            s.name
            for s in image.symtab + image.dynsym
            if s.name and s.kind not in (SymbolKind.FILE, SymbolKind.SECTION)
        )
    return frozenset(image.imported_names) | frozenset(e.name for e in image.exports)
