"""`ar(1)` static archive reader: members and defined symbols (dossier 0016).

The single reader for `.a` files (`libcrypto.a`, `libmbedcrypto.a`).

Format (`ar(5)`, System V/GNU and BSD): magic `!<arch>\\n`, then members, each
a 60-byte header (name 16, mtime 12, uid 6, gid 6, mode 8, size 10, "`\\n" 2)
and a body padded to even length. Long names: GNU uses the `//` member and
`/<offset>`; BSD uses `#1/<length>` with the name at the start of the body.

Symbols:
- Preferred: the System V index member `/` (big-endian count, offsets, then
  NUL-terminated names; `/SYM64/` uses 8-byte words). It is what the linker
  and `nm -s` use.
- Fallback: archives without an index still contain ELF objects, so their
  `.symtab` sections are swept. A missing index never means "no symbols".
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.binary_image import memoised, read_image

_MAGIC = b"!<arch>\n"
_HEADER_SIZE = 60
_NAME_FIELD = slice(0, 16)
_SIZE_FIELD = slice(48, 58)
_BSD_NAME_PREFIX = "#1/"
_BSD_INDEX_PREFIX = "__.SYMDEF"
_INDEXES = {"/": 4, "/SYM64/": 8}  # index member name -> word size


@dataclass(frozen=True)
class ArchiveMember:
    name: str
    """The member's file name, long-name tables resolved; ``/`` and ``//`` for
    the index and long-name table themselves."""

    start: int
    """Offset of the member's content in the archive."""

    size: int

    @property
    def is_special(self) -> bool:
        """True for the symbol index or long-name table (BSD: `__.SYMDEF*`)."""
        return self.name.startswith(("/", _BSD_INDEX_PREFIX))


@dataclass(frozen=True)
class ArchiveSymbols:
    """Symbols an archive defines, and `source`: index or `.symtab` sweep.

    The index lists only exported definitions; a sweep also sees locals, so
    counts differ by source.
    """

    names: tuple[str, ...]
    source: str  # "archive-index" | "symtab" | "none"


def is_archive(data: bytes) -> bool:
    return data.startswith(_MAGIC)


def archive_members(data: bytes) -> tuple[ArchiveMember, ...]:
    """Every complete member, in order. Stops at truncation or a bad header. Cached per buffer."""
    if not is_archive(data):
        return ()
    return memoised(data, "archive-members", lambda: _walk(data))


def _walk(data: bytes) -> tuple[ArchiveMember, ...]:
    out: list[ArchiveMember] = []
    long_names = b""
    cursor = len(_MAGIC)
    while cursor + _HEADER_SIZE <= len(data):
        header = data[cursor : cursor + _HEADER_SIZE]
        raw_size = header[_SIZE_FIELD].decode("ascii", "replace").strip()
        if not raw_size.isdigit():
            break
        size = int(raw_size)
        body = cursor + _HEADER_SIZE
        if body + size > len(data):
            break  # truncated archive: stop at the last complete member
        raw_name = header[_NAME_FIELD].decode("ascii", "replace").strip()
        name, start, length = raw_name, body, size
        if raw_name == "//":
            long_names = data[body : body + size]
        elif raw_name.startswith("/") and raw_name[1:].isdigit() and long_names:
            offset = int(raw_name[1:])
            end = long_names.find(b"\n", offset)
            name = long_names[offset : end if end >= 0 else len(long_names)].decode(
                "utf-8", "replace"
            )
        elif raw_name.startswith(_BSD_NAME_PREFIX) and raw_name[3:].isdigit():
            name_length = min(int(raw_name[3:]), size)
            name = data[body : body + name_length].rstrip(b"\x00").decode("utf-8", "replace")
            start, length = body + name_length, size - name_length
        if name not in _INDEXES and name != "//":
            name = name.removesuffix("/")  # GNU terminates names with `/`
        out.append(ArchiveMember(name=name, start=start, size=length))
        cursor = body + size + (size % 2)
    return tuple(out)


def member_at(data: bytes, offset: int) -> ArchiveMember | None:
    """The member whose content holds `offset` (binary search)."""
    members = archive_members(data)
    starts = memoised(data, "archive-starts", lambda: [m.start for m in members])
    index = bisect.bisect_right(starts, offset) - 1
    if index < 0:
        return None
    member = members[index]
    return member if offset < member.start + member.size else None


def _parse_index(body: bytes, word: int) -> tuple[str, ...]:
    """Parse an index member: count, offsets, names.

    Big-endian; 4-byte words for `/`, 8 for `/SYM64/`.
    """
    if len(body) < word:
        return ()
    count = int.from_bytes(body[:word], "big")
    names_start = word + word * count
    if count == 0 or names_start > len(body):
        return ()
    raw = body[names_start:].split(b"\x00")
    names = tuple(part.decode("utf-8", "replace") for part in raw if part)
    # The index declares how many names it holds; fewer means a malformed or
    # truncated member, and guessing past it would invent symbols.
    return names[:count]


def read_symbols(data: bytes) -> ArchiveSymbols:
    """Every symbol name a static archive defines.

    Uses the index if present, else sweeps each member's `.symtab` (all named
    entries). Never raises.
    """
    members = archive_members(data)
    for member in members:
        if member.name in _INDEXES:
            body = data[member.start : member.start + member.size]
            indexed = _parse_index(body, _INDEXES[member.name])
            if indexed:
                return ArchiveSymbols(indexed, "archive-index")
            break

    swept: dict[str, None] = {}
    for member in members:
        if member.is_special:
            continue
        image = read_image(data, member.start, member.size)
        if image is not None:
            swept.update((s.name, None) for s in image.symtab if s.name)
    return ArchiveSymbols(tuple(swept), "symtab" if swept else "none")
