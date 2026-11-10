"""The roots a compiled binary's own headers define, for call-site reachability (dossier 0027).

Ghidra's "external entry points" are not usable as roots: for an unstripped ELF executable they
include every global function symbol (`main`, every helper), which makes every function a root
(found on the cparams corpus, 2026-11-10). The headers say what the loader actually starts:

- ELF (System V gABI): the entry point `e_entry`; exports are the *defined function symbols of
  `.dynsym`* (what the dynamic linker can resolve -- `.symtab` globals are not exports). A
  shared library is `ET_DYN` without `PT_INTERP`.
- PE (Microsoft PE/COFF specification): `AddressOfEntryPoint` (`DllMain` for a DLL), the TLS
  callbacks, and the export table; a library has `IMAGE_FILE_DLL`.
- Mach-O: the entry point (`LC_MAIN`) and the exported symbols; a library is `MH_DYLIB`.

Initialisation tables (`.init_array`, `.ctors`, `.CRT$X*`, `__mod_init_func`) are read by
`ghidra/ReachGraph.java` itself. Entry points are passed as file offsets, which Ghidra maps to its
own addresses (`Memory.locateAddressesForFileOffset`), so rebasing does not matter.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import lief


@dataclass(frozen=True)
class RootSpec:
    kind: str  # "exe" or "lib"
    entry_offsets: tuple[int, ...] = ()
    exports: tuple[str, ...] = field(default=())

    def to_text(self) -> str:
        """The format ReachGraph.java reads: `kind=`, `entry=` (comma-separated offsets),
        then one `export=` line per exported function."""
        lines = [f"kind={self.kind}", "entry=" + ",".join(str(o) for o in self.entry_offsets)]
        lines += [f"export={name}" for name in self.exports]
        return "\n".join(lines) + "\n"


def _offset(convert: object, address: int) -> int | None:
    try:
        value = convert(address)  # type: ignore[operator]
    except Exception:  # lief raises on an address outside every segment
        return None
    return value if isinstance(value, int) and value > 0 else None


def _text(name: str | bytes) -> str:
    return name.decode("utf-8", "replace") if isinstance(name, bytes) else name


def binary_roots(path: Path) -> RootSpec | None:
    """The binary's roots, or None when lief cannot read it (ReachGraph then falls back to
    Ghidra's entry points, which only over-reach: never a wrong `no`)."""
    lief.logging.disable()
    parsed = lief.parse(str(path))  # a universal Mach-O: lief returns its first slice
    if isinstance(parsed, lief.ELF.Binary):
        library = (
            parsed.header.file_type == lief.ELF.Header.FILE_TYPE.DYN and not parsed.has_interpreter
        )
        entry = (
            _offset(parsed.virtual_address_to_offset, parsed.entrypoint)
            if parsed.entrypoint
            else None
        )
        exports = [
            _text(s.name)
            for s in parsed.dynamic_symbols
            if s.is_function and s.value != 0 and s.shndx != 0 and s.name
        ]
        return RootSpec(
            "lib" if library else "exe", (entry,) if entry else (), tuple(sorted(set(exports)))
        )
    if isinstance(parsed, lief.PE.Binary):
        library = parsed.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL)
        offsets: list[int] = []
        rva = parsed.optional_header.addressof_entrypoint
        if rva and (o := _offset(parsed.rva_to_offset, rva)):
            offsets.append(o)
        if parsed.has_tls and parsed.tls is not None:
            base = parsed.optional_header.imagebase
            for va in parsed.tls.callbacks:
                if (o := _offset(parsed.rva_to_offset, va - base)) is not None:
                    offsets.append(o)
        exports = sorted({_text(f.name) for f in parsed.exported_functions if f.name})
        return RootSpec("lib" if library else "exe", tuple(offsets), tuple(exports))
    if isinstance(parsed, lief.MachO.Binary):
        library = parsed.header.file_type == lief.MachO.Header.FILE_TYPE.DYLIB
        entry = (
            _offset(parsed.virtual_address_to_offset, parsed.entrypoint)
            if parsed.entrypoint
            else None
        )
        exports = sorted({_text(s.name) for s in parsed.exported_symbols if s.name})
        return RootSpec("lib" if library else "exe", (entry,) if entry else (), tuple(exports))
    return None
