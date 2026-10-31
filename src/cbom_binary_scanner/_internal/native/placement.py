"""Phase L1: turn a byte offset into a location (docs/plans/localization-first-native-tiers.md).

Before this, almost no findings named a function (0.1% on `docker.exe`), and
`libcrypto.a` gave 131 assets located only as "somewhere in this 8 MB archive".

A `Placement` holds whatever the container supports: archive member,
section, offset, and virtual address. Static archive members are
relocatable (`sh_addr == 0`), so `virtual_address` is `None` there rather
than faked.

Sections come from `binary_image.read_image`; no headers are parsed here.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.ar_archive import archive_members, is_archive, member_at
from cbom_binary_scanner._internal.native.binary_image import Section, read_image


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


def resolve(data: bytes, offset: int) -> Placement | None:
    """Where `offset` in `data` is, or `None` for an unknown format.

    An offset outside every section still gets a `Placement` (`section=None`)
    if the container was understood.
    """
    if offset < 0 or offset >= len(data):
        return None

    member_name: str | None = None
    member_start = 0
    if is_archive(data):
        member = member_at(data, offset)
        if member is None:
            return None
        member_name, member_start = member.name, member.start
        image = read_image(data, member.start, member.size)
    else:
        image = read_image(data)
        if image is None:
            return None
    sections = () if image is None else image.sections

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
    image = None if is_archive(data) else read_image(data)
    return () if image is None else image.sections


# Joins selected sections so a byte pattern can never straddle two of them:
# every hardware-instruction pattern needs a nonzero opcode byte after its
# prefix, which a run of zeros cannot supply.
_SECTION_SEPARATOR = b"\x00" * 4


def executable_bytes(data: bytes) -> bytes | None:
    """Bytes of every executable section, or `None` if sections cannot be read.

    `None` means unknown, not "no code". Data, resources, debug info, overlays
    and signatures are excluded.
    """
    return _selected_bytes(data, lambda s: s.executable)


def image_bytes(data: bytes) -> bytes | None:
    """Bytes of every loaded section plus symbol string tables; `None` if sections cannot be read.

    Excludes debug info, `.comment` banners and gccgo `.go_export` (source
    declarations such as the `crypto.Hash` enum, not code).
    """
    return _selected_bytes(data, lambda s: s.loaded or s.holds_symbol_names)


def all_sections(data: bytes) -> Iterator[Section]:
    """Sections of a bare image or of every archive member, with absolute offsets."""
    if is_archive(data):
        for member in archive_members(data):
            image = None if member.is_special else read_image(data, member.start, member.size)
            if image is not None:
                yield from image.sections
    else:
        yield from sections_of(data)


def _selected_bytes(data: bytes, keep: Callable[[Section], bool]) -> bytes | None:
    """The kept sections' bytes, joined so a match can never straddle two of them."""
    if not is_archive(data) and not sections_of(data):
        return None
    return _SECTION_SEPARATOR.join(
        data[s.file_offset : s.file_offset + s.size]
        for s in all_sections(data)
        if keep(s) and s.occupies_file
    )
