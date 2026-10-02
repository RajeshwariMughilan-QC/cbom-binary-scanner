"""Phase L1 — turning a byte offset into a place (see
`docs/plans/localization-first-native-tiers.md`).

**The problem.** Measured on 2026-09-26, `location.function` is set on 0.1% of
`docker.exe`'s findings and 0.0% of `libcrypto.a`'s. Every other tier reports a
raw file offset, so `libcrypto.a` yields 131 assets that each say "this
algorithm is somewhere in this 8 MB archive". That is not something anyone can
migrate from, and it is the gap the localization phases exist to close.

This module is the substrate for the rest: given an offset into whatever blob
the scanner was handed, say *where* that is.

**Why a `Placement` and not just an address.** The obvious design is
offset → virtual address, and for a linked executable that is right. It is
wrong for the corpus. A static archive is a bag of relocatable objects whose
sections all have `sh_addr == 0` — they have no virtual address until a linker
assigns one. Reporting `0x0`, or the archive-relative byte offset dressed up as
an address, would both be worse than saying nothing. The honest answer for a
`.a` is *which member, which section, how far in*, and that is exactly what
`ar_archive` plus a per-member ELF parse can give.

So `Placement` carries whichever of those a given container can actually
support, and `virtual_address` is `None` when the format does not define one
rather than being faked.

Formats handled natively, with no new dependency: ELF (executables, shared
objects and relocatable objects), PE, and `ar` archives with ELF members.
Mach-O goes through LIEF, which is already an optional dependency, and is
absent rather than wrong when that extra is not installed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.ar_archive import is_archive, members

_ELF_MAGIC = b"\x7fELF"
_PE_MAGIC = b"PE\x00\x00"
_MZ_MAGIC = b"MZ"

_ELFCLASS32, _ELFCLASS64 = 1, 2
_ELFDATA2LSB, _ELFDATA2MSB = 1, 2
_ET_REL = 1

_SHT_NOBITS = 8
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4

# An `ar` header is 60 bytes of fixed-width ASCII fields.
_AR_MAGIC = b"!<arch>\n"
_AR_HEADER_SIZE = 60


@dataclass(frozen=True)
class Section:
    """One section, and where it lives in both the file and the address space."""

    name: str
    file_offset: int
    size: int
    virtual_address: int | None
    """``None`` for a relocatable object, whose sections are not yet assigned
    addresses — not ``0``, which would be a real address in some formats."""

    executable: bool
    writable: bool
    occupies_file: bool
    """``False`` for `.bss`-style sections, which have a size and an address
    but no bytes. An offset can never resolve into one, and treating their
    nominal file offset as real would misattribute whatever follows them."""


@dataclass(frozen=True)
class Placement:
    """Where a byte offset actually is."""

    section: str | None
    section_offset: int | None
    virtual_address: int | None
    member: str | None
    """Archive member name, when the offset fell inside an `ar` archive. This
    is the meaningful container for the corpus, which is static archives."""

    member_offset: int | None
    """The offset rebased to the start of that member, which is the frame the
    member's own section headers and symbols are expressed in."""

    executable: bool = False
    writable: bool = False

    def describe(self) -> str:
        """A short human-readable location, for a coverage detail or a log."""
        parts = []
        if self.member:
            parts.append(self.member)
        if self.section:
            offset = f"+0x{self.section_offset:x}" if self.section_offset else ""
            parts.append(f"{self.section}{offset}")
        if self.virtual_address is not None:
            parts.append(f"0x{self.virtual_address:x}")
        return " ".join(parts) if parts else "unplaced"


def _sections_elf(data: bytes, base: int = 0) -> tuple[tuple[Section, ...], bool]:
    """Sections of the ELF at ``base``, and whether it is relocatable.

    ``base`` lets an archive member be parsed in place without copying it out.
    """
    if len(data) < base + 64 or data[base : base + 4] != _ELF_MAGIC:
        return (), False
    ei_class, ei_data = data[base + 4], data[base + 5]
    if ei_class not in (_ELFCLASS32, _ELFCLASS64) or ei_data not in (
        _ELFDATA2LSB,
        _ELFDATA2MSB,
    ):
        return (), False
    is64 = ei_class == _ELFCLASS64
    endian = "<" if ei_data == _ELFDATA2LSB else ">"

    try:
        e_type = struct.unpack_from(f"{endian}H", data, base + 16)[0]
        if is64:
            e_shoff = struct.unpack_from(f"{endian}Q", data, base + 40)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}3H", data, base + 58)
        else:
            e_shoff = struct.unpack_from(f"{endian}I", data, base + 32)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}3H", data, base + 46)
    except struct.error:
        return (), False
    if not e_shoff or not e_shnum:
        return (), False

    relocatable = e_type == _ET_REL
    entry_size = 64 if is64 else 40
    raw: list[tuple[int, int, int, int, int, int]] = []
    for index in range(e_shnum):
        entry = base + e_shoff + index * e_shentsize
        if entry + entry_size > len(data):
            return (), relocatable
        try:
            name_off, sh_type = struct.unpack_from(f"{endian}II", data, entry)
            if is64:
                sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}4Q", data, entry + 8
                )
            else:
                sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian}4I", data, entry + 8
                )
        except struct.error:
            return (), relocatable
        raw.append((name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

    names = b""
    if e_shstrndx < len(raw):
        _, _, _, _, str_off, str_size = raw[e_shstrndx]
        names = data[base + str_off : base + str_off + str_size]

    sections = []
    for name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size in raw:
        end = names.find(b"\x00", name_off)
        name = names[name_off : end if end >= 0 else len(names)].decode("utf-8", "replace")
        sections.append(
            Section(
                name=name,
                file_offset=base + sh_offset,
                size=sh_size,
                # A relocatable object's sections are unplaced. `sh_addr` is 0
                # there, and 0 is a real address elsewhere, so the distinction
                # has to be carried rather than inferred from the value.
                virtual_address=None if relocatable or not sh_flags & _SHF_ALLOC else sh_addr,
                executable=bool(sh_flags & _SHF_EXECINSTR),
                writable=bool(sh_flags & _SHF_WRITE),
                occupies_file=sh_type != _SHT_NOBITS,
            )
        )
    return tuple(sections), relocatable


def _sections_pe(data: bytes) -> tuple[Section, ...]:
    if not data.startswith(_MZ_MAGIC) or len(data) < 0x40:
        return ()
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off : pe_off + 4] != _PE_MAGIC:
            return ()
        n_sections, _ = struct.unpack_from("<HI", data, pe_off + 6)
        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        magic = struct.unpack_from("<H", data, pe_off + 24)[0]
        # PE32 stores ImageBase as u32 at +28; PE32+ as u64 at +24 of the
        # optional header's windows-specific fields.
        image_base = (
            struct.unpack_from("<Q", data, pe_off + 24 + 24)[0]
            if magic == 0x20B
            else struct.unpack_from("<I", data, pe_off + 24 + 28)[0]
        )
    except struct.error:
        return ()

    table = pe_off + 24 + opt_size
    sections = []
    for index in range(n_sections):
        entry = table + index * 40
        if entry + 40 > len(data):
            break
        raw_name = data[entry : entry + 8].rstrip(b"\x00")
        try:
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<4I", data, entry + 8
            )
            characteristics = struct.unpack_from("<I", data, entry + 36)[0]
        except struct.error:
            break
        sections.append(
            Section(
                name=raw_name.decode("utf-8", "replace"),
                file_offset=raw_pointer,
                size=raw_size or virtual_size,
                virtual_address=image_base + virtual_address,
                executable=bool(characteristics & 0x20000000),
                writable=bool(characteristics & 0x80000000),
                occupies_file=raw_pointer != 0 and raw_size != 0,
            )
        )
    return tuple(sections)


def _archive_member_at(data: bytes, offset: int) -> tuple[str, int] | None:
    """The `(name, start)` of the archive member containing ``offset``.

    Walks the member chain rather than indexing, because member sizes are
    variable and the long-name table makes names indirect.
    """
    if not data.startswith(_AR_MAGIC):
        return None
    long_names = b""
    cursor = len(_AR_MAGIC)
    while cursor + _AR_HEADER_SIZE <= len(data):
        header = data[cursor : cursor + _AR_HEADER_SIZE]
        raw_name = header[:16].decode("ascii", "replace").strip()
        try:
            size = int(header[48:58].decode("ascii", "replace").strip() or "0")
        except ValueError:
            return None
        body = cursor + _AR_HEADER_SIZE
        if raw_name == "//":
            long_names = data[body : body + size]
        name = raw_name.rstrip("/")
        if raw_name.startswith("/") and raw_name[1:].isdigit() and long_names:
            start = int(raw_name[1:])
            end = long_names.find(b"/\n", start)
            if end < 0:
                end = long_names.find(b"\n", start)
            name = long_names[start : end if end >= 0 else len(long_names)].decode(
                "ascii", "replace"
            )
        if body <= offset < body + size:
            return name, body
        cursor = body + size + (size % 2)  # members are 2-byte aligned
    return None


def resolve(data: bytes, offset: int) -> Placement | None:
    """Where byte ``offset`` of ``data`` is, or ``None`` for an unknown format.

    An offset that falls in no section still returns a `Placement` (with
    `section=None`) when the container itself was understood — "in this archive
    member, between sections" is a more honest answer than nothing, and the
    caller can tell the two apart.
    """
    if offset < 0 or offset >= len(data):
        return None

    member_name: str | None = None
    member_start = 0
    if is_archive(data):
        found = _archive_member_at(data, offset)
        if found is None:
            return None
        member_name, member_start = found
        sections, _ = _sections_elf(data, member_start)
    elif data.startswith(_ELF_MAGIC):
        sections, _ = _sections_elf(data)
    elif data.startswith(_MZ_MAGIC):
        sections = _sections_pe(data)
    else:
        return None

    member_offset = offset - member_start if member_name is not None else None
    for section in sections:
        if not section.occupies_file or not section.size:
            continue
        if section.file_offset <= offset < section.file_offset + section.size:
            delta = offset - section.file_offset
            return Placement(
                section=section.name,
                section_offset=delta,
                virtual_address=(
                    section.virtual_address + delta if section.virtual_address is not None else None
                ),
                member=member_name,
                member_offset=member_offset,
                executable=section.executable,
                writable=section.writable,
            )
    return Placement(
        section=None,
        section_offset=None,
        virtual_address=None,
        member=member_name,
        member_offset=member_offset,
    )


def sections_of(data: bytes) -> tuple[Section, ...]:
    """Every section of a bare ELF or PE image. Empty for other inputs."""
    if data.startswith(_ELF_MAGIC):
        return _sections_elf(data)[0]
    if data.startswith(_MZ_MAGIC):
        return _sections_pe(data)
    return ()


# Joins executable sections so a byte pattern can never straddle two of them:
# every hardware-instruction pattern needs a nonzero opcode byte after its
# prefix, which a run of zeros cannot supply.
_SECTION_SEPARATOR = b"\x00" * 4


def executable_bytes(data: bytes) -> bytes | None:
    """The bytes of every executable section, or ``None`` when the format's
    sections cannot be read (Mach-O, raw firmware, an ELF without section
    headers) — "unknown", which the caller must not confuse with "no code".

    An archive is walked member by member, since each object file carries its
    own section headers. Data, resources, debug info, overlays and an
    Authenticode blob are all outside the result, which is the point: an
    instruction pattern found there is a coincidence, not an instruction.
    """
    if is_archive(data):
        chunks = [
            member[s.file_offset : s.file_offset + s.size]
            for _, member in members(data)
            for s in sections_of(member)
            if s.executable and s.occupies_file
        ]
        return _SECTION_SEPARATOR.join(chunks)
    sections = sections_of(data)
    if not sections:
        return None
    return _SECTION_SEPARATOR.join(
        data[s.file_offset : s.file_offset + s.size]
        for s in sections
        if s.executable and s.occupies_file
    )
