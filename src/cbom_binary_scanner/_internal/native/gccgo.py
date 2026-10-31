"""Go names from gccgo (GCC-built Go) binaries.

gccgo writes no `pclntab` or `buildinfo`. Its Go names are ordinary ELF
symbols (mangled), plus a `.go_export` section. On gccgo 13 builds, `crypto/*`
functions appear in `.symtab` (e.g. `crypto_1rsa.GenerateKey`); `-s` strips
symbols but `.go_export` still lists all linked packages.

Symbol mangling (`gcc/go/gofrontend/names.cc`):
- GCC 11+: `__`=`_`, `_0`=`.`, `_1`=`/`, `_2`=`*`, `_3`=`,`, `_4`=`{`, `_5`=`}`,
  `_6`=`[`, `_7`=`]`, `_8`=`(`, `_9`=`)`, `_a`=`"`, `_b`=space, `_c`=`;`,
  then `_xNN`, `_uNNNN`, `_UNNNNNNNN`.
- GCC 9-10: `..zNN`, `..uNNNN`, `..UNNNNNNNN` (`crypto..z2frsa.GenerateKey`).

Basic names are `PKGPATH.NAME` or `PKGPATH.TYPE.NAME`. Compiler-generated
names contain `..` (`..d`, `..f`, `..types`); `PKGPATH..import` names an
imported package.

`.go_export` (`export.cc`): per package, a `v1;`/`v2;`/`v3;` magic,
`package NAME`, then `pkgpath PATH`. Only the `pkgpath` header line names a
linked package.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.binary_image import ImageFormat, read_image
from cbom_binary_scanner._internal.native.placement import all_sections
from cbom_binary_scanner._internal.native.symbol_table import symbol_table

# gcc/go/go-backend.cc: GO_EXPORT_SECTION_NAME.
_EXPORT_SECTION = ".go_export"
# export.cc: Export::v1_magic, v2_magic, cur_magic — then the `package` line.
_EXPORT_HEADER = re.compile(rb"v[123];\npackage [^\n]+\npkgpath ([^\n]+)\n")
# The shared runtime a dynamically linked gccgo program needs (libgo.so.N).
_LIBGO = re.compile(r"^libgo\.so(\.\d+)*$")
# names.cc: a package's import (initialiser) function is PKGPATH..import.
_IMPORT_SUFFIX = "..import"

_SHORT_ESCAPES = {
    "_": "_",
    "0": ".",
    "1": "/",
    "2": "*",
    "3": ",",
    "4": "{",
    "5": "}",
    "6": "[",
    "7": "]",
    "8": "(",
    "9": ")",
    "a": '"',
    "b": " ",
    "c": ";",
}
_HEX_ESCAPE_WIDTH = {"x": 2, "u": 4, "U": 8}
_LEGACY_ESCAPE = re.compile(r"\.\.(?:z([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
# How GCC 10 and earlier wrote the `/` every non-trivial package path contains.
_LEGACY_SLASH = "..z2f"


def is_gccgo_binary(data: bytes) -> bool:
    """True if built by gccgo: `.go_export` is present or the runtime is `libgo.so`."""
    if any(True for _ in _export_sections(data)):
        return True
    image = read_image(data)
    if image is None or image.format is not ImageFormat.ELF:
        return False
    return any(_LIBGO.match(lib) for lib in image.needed_libraries)


@dataclass(frozen=True)
class GccgoNames:
    functions: tuple[str, ...]
    """Every basic Go name in the symbol tables — defined and imported alike,
    as for C — decoded: `crypto/rsa.GenerateKey`, `crypto/tls.Conn.Read`.
    Empty for a stripped binary."""

    packages: tuple[str, ...]
    """Packages the binary links or imports: the `pkgpath` of each export-data
    block, and each `PKGPATH..import` symbol — the package initialiser
    (names.cc), which a program references for every package it transitively
    imports that has one, so a binary using `libgo.so` names its imports even
    when no function is called. A package with no `init()` has only an
    unreferenced dummy, so this is a lower bound on what the process loads."""


def read_names(data: bytes) -> GccgoNames:
    """The Go names a gccgo binary carries, sorted."""
    symbols = symbol_table(data).names
    legacy = any(_LEGACY_SLASH in name for name in symbols)
    decoded = {decode_symbol(name, legacy=legacy) for name in symbols if "." in name}
    functions = sorted(n for n in decoded if ".." not in n and not n.startswith("."))
    packages = {n.removesuffix(_IMPORT_SUFFIX) for n in decoded if n.endswith(_IMPORT_SUFFIX)}
    for blob in _export_sections(data):
        packages.update(m.decode("utf-8", "replace") for m in _EXPORT_HEADER.findall(blob))
    return GccgoNames(functions=tuple(functions), packages=tuple(sorted(packages)))


def decode_symbol(name: str, *, legacy: bool = False) -> str:
    """Decode a gccgo symbol to Go spelling. `legacy=True` selects the GCC 9/10 scheme.

    The caller picks the scheme once per binary."""
    if legacy:
        return _LEGACY_ESCAPE.sub(lambda m: chr(int(next(g for g in m.groups() if g), 16)), name)
    out: list[str] = []
    i = 0
    while i < len(name):
        char = name[i]
        escape = name[i + 1] if char == "_" and i + 1 < len(name) else ""
        if escape in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[escape])
            i += 2
        elif escape in _HEX_ESCAPE_WIDTH:
            width = _HEX_ESCAPE_WIDTH[escape]
            digits = name[i + 2 : i + 2 + width]
            if len(digits) == width and all(c in "0123456789abcdefABCDEF" for c in digits):
                out.append(chr(int(digits, 16)))
                i += 2 + width
            else:
                out.append(char)
                i += 1
        else:
            out.append(char)
            i += 1
    return "".join(out)


def _export_sections(data: bytes) -> Iterator[bytes]:
    """The `.go_export` section of an ELF, or of each ELF member of an archive."""
    for section in all_sections(data):
        if section.name == _EXPORT_SECTION and section.occupies_file:
            yield data[section.file_offset : section.file_offset + section.size]
