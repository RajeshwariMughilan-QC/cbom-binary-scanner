"""PE `VERSIONINFO` resource: the version a Windows DLL declares for itself.

A Windows linker places the `VS_VERSIONINFO` structure in the resource tree
under type `RT_VERSION` (16). Its layout is documented by Microsoft
("VS_VERSIONINFO structure", "VS_FIXEDFILEINFO structure", "StringFileInfo",
"StringTable" and "String" on Microsoft Learn): every node is
`wLength, wValueLength, wType, szKey (UTF-16, NUL-terminated)`, padded to a
32-bit boundary, then its value, padded again, then its children. The root's
value is a `VS_FIXEDFILEINFO` (signature `0xFEEF04BD`); its `StringFileInfo`
child holds one `StringTable` per language, whose `String` children are the
`ProductName`/`ProductVersion`/`FileVersion`/`CompanyName` pairs Explorer
shows.

This is the principled source for a Windows library's version: a vendor
statement in a fixed place, rather than the nearest bare `X.Y.Z` literal to
a symbol (the heuristic that once read "Nettle 1.3" out of an unrelated
number). Hostile input: every offset is bounds-checked, recursion is
depth-limited and the walk is capped, so a malformed resource yields `None`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.dispatch.pe_structure import parse_pe_headers, rva_to_offset

_RESOURCE_DIRECTORY_INDEX = 2
_RT_VERSION = 16
_FIXED_FILE_INFO_SIGNATURE = 0xFEEF04BD
_MAX_DEPTH = 4
_MAX_NODES = 512
_MAX_ENTRIES = 256


@dataclass(frozen=True)
class PeVersionInfo:
    """The version resource's string table (first language) and the binary
    file/product versions from `VS_FIXEDFILEINFO`."""

    strings: dict[str, str]
    file_version: str | None
    product_version: str | None

    def get(self, key: str) -> str | None:
        return self.strings.get(key)


def _align4(offset: int) -> int:
    return (offset + 3) & ~3


def _utf16z(data: bytes, offset: int, end: int) -> tuple[str, int] | None:
    cursor = offset
    while cursor + 1 < end:
        if data[cursor] == 0 and data[cursor + 1] == 0:
            return data[offset:cursor].decode("utf-16-le", errors="replace"), cursor + 2
        cursor += 2
    return None


@dataclass(frozen=True)
class _Node:
    key: str
    value: bytes
    value_is_text: bool
    children: tuple[_Node, ...]


def _parse_node(
    data: bytes, offset: int, limit: int, depth: int, budget: list[int]
) -> _Node | None:
    if depth > _MAX_DEPTH or budget[0] <= 0 or offset + 6 > limit:
        return None
    budget[0] -= 1
    length, value_length, value_type = struct.unpack_from("<HHH", data, offset)
    end = offset + length
    if length < 6 or end > limit:
        return None
    key = _utf16z(data, offset + 6, end)
    if key is None:
        return None
    name, cursor = key
    cursor = _align4(cursor)
    # wValueLength counts WORDs for text values and bytes for binary ones.
    value_bytes = value_length * 2 if value_type == 1 else value_length
    value = data[cursor : min(cursor + value_bytes, end)]
    cursor = _align4(cursor + value_bytes)
    children: list[_Node] = []
    while cursor + 6 <= end and budget[0] > 0:
        child = _parse_node(data, cursor, end, depth + 1, budget)
        if child is None:
            break
        children.append(child)
        (child_length,) = struct.unpack_from("<H", data, cursor)
        cursor = _align4(cursor + child_length)
    return _Node(name, value, value_type == 1, tuple(children))


def _version_resource(data: bytes) -> bytes | None:
    headers = parse_pe_headers(data)
    if headers is None or len(headers.data_directories) <= _RESOURCE_DIRECTORY_INDEX:
        return None
    rva, size = headers.data_directories[_RESOURCE_DIRECTORY_INDEX]
    base = rva_to_offset(rva, headers.sections) if rva and size else None
    if base is None:
        return None

    def entries(directory: int) -> list[tuple[int, int]]:
        start = base + directory
        if start + 16 > len(data):
            return []
        named, by_id = struct.unpack_from("<HH", data, start + 12)
        out = []
        for index in range(min(named + by_id, _MAX_ENTRIES)):
            entry = start + 16 + index * 8
            if entry + 8 > len(data):
                break
            out.append(struct.unpack_from("<II", data, entry))
        return out

    level = [(name, target) for name, target in entries(0) if name == _RT_VERSION]
    for _ in range(3):
        if not level:
            return None
        _name, target = level[0]
        if not target & 0x80000000:
            data_entry = base + target
            if data_entry + 8 > len(data):
                return None
            data_rva, data_size = struct.unpack_from("<II", data, data_entry)
            offset = rva_to_offset(data_rva, headers.sections)
            if offset is None or offset + data_size > len(data):
                return None
            return data[offset : offset + data_size]
        level = entries(target & 0x7FFFFFFF)
    return None


def _fixed_version(value: bytes, most: int, least: int) -> str | None:
    if len(value) < 52:
        return None
    signature = struct.unpack_from("<I", value, 0)[0]
    if signature != _FIXED_FILE_INFO_SIGNATURE:
        return None
    ms, ls = struct.unpack_from("<II", value, most), struct.unpack_from("<I", value, least)[0]
    major, minor = ms[0] >> 16, ms[0] & 0xFFFF
    return f"{major}.{minor}.{ls >> 16}.{ls & 0xFFFF}"


def parse_pe_version_info(data: bytes) -> PeVersionInfo | None:
    """The `VERSIONINFO` resource of a PE image, or `None` when the image
    has none or it does not parse."""
    resource = _version_resource(data)
    if resource is None:
        return None
    root = _parse_node(resource, 0, len(resource), 0, [_MAX_NODES])
    if root is None or root.key != "VS_VERSION_INFO":
        return None
    strings: dict[str, str] = {}
    for child in root.children:
        if child.key != "StringFileInfo" or not child.children:
            continue
        for item in child.children[0].children:
            if item.value_is_text:
                text = item.value.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
                strings[item.key] = text.strip()
        break
    return PeVersionInfo(
        strings=strings,
        file_version=_fixed_version(root.value, 8, 12),
        product_version=_fixed_version(root.value, 16, 20),
    )
