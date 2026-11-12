"""Script bundles (dossier 0034): Electron `.asar` archives and Node single-executable apps.

**asar** (`@electron/asar`, MIT: `src/disk.ts`, `src/pickle.ts`): a Chromium Pickle holding the
header's size (payload 4 bytes: `04 00 00 00`, then the uint32 size), then the header Pickle
(uint32 payload size, uint32 string length, the JSON string, padded to 4), then the files
concatenated. The JSON is a `files` tree; a file is `{"size": n, "offset": "<decimal>"}` from
the start of the data (8 + the header Pickle's size); `"unpacked": true` files live beside the
archive in `<name>.asar.unpacked/` and are not in it; `"link"` entries are symlinks.

**phar** (php-src `ext/phar/phar.c` `phar_parse_pharfile`; checked against archives PHP's own
`Phar` class wrote): the stub ends at `__HALT_COMPILER();`, optionally ` ?>` and a line end; then
the manifest, little-endian: uint32 manifest length, uint32 file count, uint16 API version,
uint32 flags, uint32 alias length + alias, uint32 metadata length + metadata; per file: uint32
name length + name, uint32 size, uint32 timestamp, uint32 compressed size, uint32 CRC-32, uint32
flags (0x1000 zlib raw deflate, 0x2000 bzip2), uint32 metadata length + metadata. The contents
follow in manifest order; a signature (flags + `GBMB`) may end the file. Tar- and zip-based
phars are read as tar / zip.

**Node SEA** (Node `src/node_sea.cc`, `src/node_sea.h`, MIT, v20-v24): `postject` injects a
`NODE_SEA_BLOB` resource and flips the fuse `NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:0`
to `:1`. The blob: uint32 magic 0x143da20, uint32 flags (1: no warning, 2: snapshot, 4: code
cache, 8: assets, 16: exec argv); since v22 one uint8 (the exec-argv extension, 0-2); then
strings, each a uint64 length and its bytes: the code path, the main script (a V8 snapshot when
flag 2 is set -- not source), the code cache (flag 4), then the assets (flag 8: a uint64 count,
then name / content pairs). The header size is not recorded, so both are tried and a parse
counts only when the code path is a UTF-8 path and every length fits.
"""

from __future__ import annotations

import bz2
import json
import struct
import zlib
from dataclasses import dataclass, field

ASAR_PREFIX = b"\x04\x00\x00\x00"
SEA_FUSE_SET = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1"
SEA_MAGIC = struct.pack("<I", 0x143DA20)
_SEA_SNAPSHOT, _SEA_CODE_CACHE, _SEA_ASSETS = 2, 4, 8
_MAX_ENTRIES = 200_000


@dataclass
class BundleParts:
    files: list[tuple[str, bytes]] = field(default_factory=list)  # (path, content)
    detail: str = ""
    problems: list[str] = field(default_factory=list)


def looks_like_asar(head: bytes) -> bool:
    if len(head) < 24 or not head.startswith(ASAR_PREFIX):
        return False
    return head[16:].lstrip().startswith(b'{"files"')


def read_asar(data: bytes) -> BundleParts | None:
    """The files of an asar archive, or None when `data` is not one."""
    if not looks_like_asar(data[:64]):
        return None
    (header_pickle_size,) = struct.unpack_from("<I", data, 4)
    (string_length,) = struct.unpack_from("<I", data, 12)
    if 16 + string_length > len(data) or 8 + header_pickle_size > len(data):
        return None
    try:
        header = json.loads(data[16 : 16 + string_length].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    base = 8 + header_pickle_size
    parts = BundleParts()
    unpacked = links = 0
    stack: list[tuple[str, dict[str, object]]] = [("", header)]
    while stack:
        prefix, node = stack.pop()
        files = node.get("files")
        if not isinstance(files, dict):
            continue
        for name, entry in sorted(files.items()):
            if not isinstance(entry, dict) or "/" in name or name in ("", ".", ".."):
                continue
            path = f"{prefix}{name}"
            if "files" in entry:
                stack.append((path + "/", entry))
            elif "link" in entry:
                links += 1
            elif entry.get("unpacked"):
                unpacked += 1
            else:
                try:
                    size = int(str(entry["size"]))
                    offset = int(str(entry["offset"]))
                except (KeyError, TypeError, ValueError):
                    parts.problems.append(f"{path}: no size / offset")
                    continue
                start = base + offset
                if size < 0 or start < base or start + size > len(data):
                    parts.problems.append(f"{path}: outside the archive")
                    continue
                parts.files.append((path, data[start : start + size]))
                if len(parts.files) > _MAX_ENTRIES:
                    parts.problems.append(f"over {_MAX_ENTRIES} entries: the rest not read")
                    return parts
    parts.detail = (
        f"asar: {len(parts.files)} files"
        + (f", {unpacked} unpacked (beside the archive, not in it)" if unpacked else "")
        + (f", {links} links" if links else "")
    )
    return parts


_HALT = b"__HALT_COMPILER();"
_PHAR_GZ, _PHAR_BZ2 = 0x1000, 0x2000


def looks_like_phar(head: bytes) -> bool:
    """A PHP stub's start; `read_phar` then finds `__HALT_COMPILER();` and checks the
    manifest (a default stub is several KB, past the sniffed head)."""
    return head.startswith((b"<?php", b"#!", b"<?"))


def read_phar(data: bytes) -> BundleParts | None:
    """The files of a phar's own (not tar / zip) format, or None when `data` is not one."""
    halt = data.find(_HALT)
    if halt < 0:
        return None
    at = halt + len(_HALT)
    for suffix in (b" ?>\r\n", b" ?>\n", b" ?>", b"\r\n", b"\n"):
        if data.startswith(suffix, at):
            at += len(suffix)
            break
    if at + 18 > len(data):
        return None
    manifest_length, count = struct.unpack_from("<II", data, at)
    end = at + 4 + manifest_length
    if end > len(data) or count > _MAX_ENTRIES:
        return None
    pos = at + 14  # length, count, API version (2), flags
    try:
        (alias_length,) = struct.unpack_from("<I", data, pos)
        pos += 4 + alias_length
        (metadata_length,) = struct.unpack_from("<I", data, pos)
        pos += 4 + metadata_length
        entries = []
        for _ in range(count):
            (name_length,) = struct.unpack_from("<I", data, pos)
            name = data[pos + 4 : pos + 4 + name_length].decode("utf-8")
            pos += 4 + name_length
            size, _, compressed, crc, flags, entry_meta = struct.unpack_from("<IIIIII", data, pos)
            pos += 24 + entry_meta
            entries.append((name, size, compressed, crc, flags))
    except (struct.error, UnicodeDecodeError):
        return None
    if pos != end:
        return None  # the manifest's own length must account for every entry
    parts = BundleParts()
    offset = end
    for name, size, compressed, crc, flags in entries:
        raw = data[offset : offset + compressed]
        offset += compressed
        if len(raw) != compressed:
            parts.problems.append(f"{name}: truncated")
            continue
        try:
            if flags & _PHAR_GZ:
                content = zlib.decompress(raw, -15)
            elif flags & _PHAR_BZ2:
                content = bz2.decompress(raw)
            else:
                content = raw
        except (zlib.error, OSError, ValueError):
            parts.problems.append(f"{name}: did not decompress")
            continue
        if len(content) != size or zlib.crc32(content) & 0xFFFFFFFF != crc:
            parts.problems.append(f"{name}: size / CRC-32 mismatch")
            continue
        if not name.endswith("/"):
            parts.files.append((name.lstrip("/"), content))
    parts.detail = f"phar: {len(parts.files)} files"
    return parts


def _string(data: bytes, at: int) -> tuple[bytes, int] | None:
    if at + 8 > len(data):
        return None
    (length,) = struct.unpack_from("<Q", data, at)
    if length > len(data) - at - 8:
        return None
    return data[at + 8 : at + 8 + length], at + 8 + length


def _sea_at(data: bytes, start: int, header: int) -> BundleParts | None:
    (flags,) = struct.unpack_from("<I", data, start + 4)
    if flags >= 32 or (header == 9 and data[start + 8] > 2):
        return None
    read = _string(data, start + header)
    if read is None:
        return None
    code_path, at = read
    try:
        path = code_path.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not path or len(path) > 4096 or any(c in path for c in "\x00\n"):
        return None
    main = _string(data, at)
    if main is None:
        return None
    code, at = main
    parts = BundleParts()
    name = path.replace("\\", "/").rsplit("/", 1)[-1] or "main.js"
    if flags & _SEA_SNAPSHOT:
        parts.problems.append(f"{name}: the main script is a V8 startup snapshot, not source")
    else:
        parts.files.append((name, code))
    if flags & _SEA_CODE_CACHE:
        cache = _string(data, at)
        if cache is None:
            return None
        at = cache[1]
    if flags & _SEA_ASSETS and at + 8 <= len(data):
        (count,) = struct.unpack_from("<Q", data, at)
        at += 8
        for _ in range(min(count, _MAX_ENTRIES)):
            key = _string(data, at)
            if key is None:
                break
            content = _string(data, key[1])
            if content is None:
                break
            at = content[1]
            parts.files.append((f"assets/{key[0].decode('utf-8', 'replace')}", content[0]))
    parts.detail = f"Node single-executable app: {path}, flags {flags:#x}, {len(parts.files)} files"
    return parts


def read_node_sea(data: bytes) -> BundleParts | None:
    """The script (and assets) of a Node single-executable app, or None."""
    if SEA_FUSE_SET not in data:
        return None
    start = data.find(SEA_MAGIC)
    while start != -1 and start + 9 <= len(data):
        for header in (9, 8):  # v22+ adds the exec-argv extension byte
            parts = _sea_at(data, start, header)
            if parts is not None:
                return parts
        start = data.find(SEA_MAGIC, start + 1)
    return BundleParts(problems=["the SEA fuse is set but no blob was read"])
