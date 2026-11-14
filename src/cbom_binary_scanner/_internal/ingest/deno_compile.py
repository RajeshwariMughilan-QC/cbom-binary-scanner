"""The files inside an executable `deno compile` wrote (dossier 0034).

Read from Deno's `cli/standalone/binary.rs` (MIT) at v1.46.3, v2.0.0, v2.2.0 and v2.9.8, eszip's
`src/v2.rs` (MIT) at 0.75.0 / 0.79.1 (the versions Deno 1.46.3 / 2.0.0 lock), and checked on
binaries Deno 1.45.5, 1.46.3, 2.0.0, 2.1.4, 2.2.0 and 2.9.8 compiled:

* **To 1.45** the data is appended, and the file ends with `d3n0l4nd` and four big-endian
  uint64 file offsets: the eszip, the metadata JSON, the npm VFS JSON, the npm files.
* **1.46 - 2.0** the same block, its offsets relative to the end of a 40-byte header
  (`d3n0l4nd` + the four offsets, the first 0), sits in a `d3n0l4nd` section / resource
  (libsui).
* **From 2.1** the section is Deno's own serialization: `d3n0l4nd`, metadata (uint64 LE length
  + JSON), the npm snapshot (uint64 + bytes), the specifier, redirect and remote-module stores,
  then the VFS: uint64 + JSON entries, uint64 + the files' bytes, and `d3n0l4nd` again. The
  stores' layout changes between minor releases (2.9 added a UTF-8 flag and renumbered media
  types), so the VFS is found from its own end: the JSON's length, the JSON, the files' length,
  and the closing `d3n0l4nd` exactly where those lengths put it. Local modules are VFS files.
  Remote (https / jsr) modules live in the stores and are reported as not read.

**eszip v2** (`ESZIP_V2`, `ESZIP2.1`, `ESZIP2.2`): for 2.2 an options section (pairs: 0 =
checksum kind, 1 = checksum size); each section is a uint32 BE length, its content and a
checksum (SHA-256, 32 bytes, before 2.2; none / SHA-256 / xxHash3 by option after). The modules
header holds entries: uint32 specifier length + specifier, a kind byte (0 module: source offset,
length, source-map offset, length as uint32 BE, then the module kind; 1 redirect; 2 npm
specifier). Since 2.1 an npm section follows; then the sources as one block (uint32 total) each
at its offset, followed by its checksum.

**VFS JSON**: directories `{"Dir": {"n" | "name", "e" | "entries": [...]}}`, files `{"File":
{"n" | "name", "o": [offset, length] | {"o": offset, "l": length}}}` (2.1-2.9; the original
source; later versions add the transpiled module `m` and its source map `s`) or `"offset"`,
`"len"` (to 2.0). The 2.1 root is a directory, later ones a list.
"""

from __future__ import annotations

import json
import re
import struct
from typing import Any

from cbom_binary_scanner._internal.ingest.script_bundles import BundleParts

MAGIC = b"d3n0l4nd"
_ESZIP_MAGICS = (b"ESZIP_V2", b"ESZIP2.1", b"ESZIP2.2")
_CHECKSUM_SIZES = {0: 0, 1: 32, 2: 8}  # eszip Checksum: NoChecksum, Sha256, XxHash3
_MAX_JSON = 64 * 1024 * 1024
_MAX_FILES = 200_000
_NEW_SECTION = re.compile(re.escape(MAGIC) + rb'.{8}\{"argv":', re.S)


def read_deno_compile(data: bytes) -> BundleParts | None:
    """The modules and files of a `deno compile` executable, or None."""
    if MAGIC not in data:
        return None
    for m in reversed(list(_NEW_SECTION.finditer(data))):
        parts = _new_section(data, m.start())
        if parts is not None:
            return parts
    if data[-40:-32] == MAGIC:  # to 1.45: appended, absolute offsets
        parts = _old_layout(data, 0, data[-32:], len(data) - 40, "Deno <= 1.45")
        if parts is not None:
            return parts
    start = data.find(MAGIC)
    while start != -1:  # 1.46 - 2.0: a section with a 40-byte header
        if data[start + 8 : start + 16] == bytes(8) and data[start + 40 : start + 48] in (
            _ESZIP_MAGICS
        ):
            parts = _old_layout(
                data, start + 40, data[start + 8 : start + 40], None, "Deno 1.46-2.0"
            )
            if parts is not None:
                return parts
        start = data.find(MAGIC, start + 1)
    return None


# --- 1.45 - 2.0 ---------------------------------------------------------------------------------


def _old_layout(
    data: bytes, base: int, offsets: bytes, end: int | None, label: str
) -> BundleParts | None:
    eszip_pos, metadata_pos, vfs_pos, files_pos = struct.unpack(">4Q", offsets)
    eszip_at, meta_at, vfs_at, files_at = (
        base + p for p in (eszip_pos, metadata_pos, vfs_pos, files_pos)
    )
    if not (eszip_at <= meta_at <= vfs_at <= files_at <= len(data)):
        return None
    modules = _eszip(data[eszip_at:meta_at])
    if modules is None:
        return None
    parts = BundleParts()
    parts.files.extend(modules)
    try:
        vfs = json.loads(data[vfs_at:files_at]) if files_at - vfs_at <= _MAX_JSON else None
    except ValueError:
        vfs = None
        parts.problems.append("the npm VFS JSON did not parse")
    if vfs:
        blob = data[files_at : end if end is not None else len(data)]
        _vfs_files(vfs, "", blob, parts)  # its root directory is `node_modules`
    parts.detail = f"Deno executable ({label}, eszip): {len(parts.files)} files"
    parts.span = (eszip_at, end if end is not None else files_at)
    return parts


def _eszip(blob: bytes) -> list[tuple[str, bytes]] | None:
    """(name, source) of every module in an eszip v2 archive, or None if it does not parse."""
    magic = blob[:8]
    if magic not in _ESZIP_MAGICS:
        return None
    at = 8
    checksum = 32 if magic != b"ESZIP2.2" else 0
    if magic == b"ESZIP2.2":
        options = _section(blob, at, 0)
        if options is None:
            return None
        content, at = options
        kind_size = None
        for i in range(0, len(content) - 1, 2):
            if content[i] == 0:
                kind_size = _CHECKSUM_SIZES.get(content[i + 1])
            elif content[i] == 1:
                kind_size = content[i + 1]
        if kind_size is None:
            return None
        checksum = kind_size
        at += checksum  # the options section's own checksum, when there is one
    header = _section(blob, at, checksum)
    if header is None:
        return None
    content, at = header
    entries: list[tuple[str, int, int]] = []
    i = 0
    while i < len(content):
        if i + 4 > len(content):
            return None
        (n,) = struct.unpack_from(">I", content, i)
        specifier = content[i + 4 : i + 4 + n].decode("utf-8", "replace")
        i += 4 + n
        if i >= len(content):
            return None
        kind = content[i]
        i += 1
        if kind == 0:
            if i + 17 > len(content):
                return None
            offset, length = struct.unpack_from(">II", content, i)
            module_kind = content[i + 16]
            i += 17
            if module_kind != 3 and length:  # 3 = opaque data
                entries.append((specifier, offset, length))
        elif kind == 1:
            (n,) = struct.unpack_from(">I", content, i)
            i += 4 + n
        elif kind == 2 and magic != b"ESZIP_V2":
            i += 4
        else:
            return None
    if magic != b"ESZIP_V2":  # the npm section
        npm = _section(blob, at, checksum)
        if npm is None:
            return None
        at = npm[1]
    if at + 4 > len(blob):
        return None
    (total,) = struct.unpack_from(">I", blob, at)
    sources = at + 4
    if sources + total > len(blob):
        return None
    out = []
    for specifier, offset, length in entries:
        if offset + length > total:
            return None
        out.append((_member(specifier), blob[sources + offset : sources + offset + length]))
    return out


def _section(blob: bytes, at: int, checksum: int) -> tuple[bytes, int] | None:
    if at + 4 > len(blob):
        return None
    (n,) = struct.unpack_from(">I", blob, at)
    if at + 4 + n + checksum > len(blob):
        return None
    return blob[at + 4 : at + 4 + n], at + 4 + n + checksum


def _member(specifier: str) -> str:
    """`file:///tmp/app/main.ts` -> `tmp/app/main.ts`; `https://deno.land/x/a.ts` ->
    `https/deno.land/x/a.ts`."""
    scheme, sep, rest = specifier.partition("://")
    if not sep:
        return specifier.replace(":", "/")
    path = rest.lstrip("/")
    return path if scheme == "file" else f"{scheme}/{path}"


# --- 2.1 and later ------------------------------------------------------------------------------


def _new_section(data: bytes, start: int) -> BundleParts | None:
    at = start + 8
    (n,) = struct.unpack_from("<Q", data, at)
    if n > _MAX_JSON or at + 8 + n > len(data):
        return None
    try:
        metadata = json.loads(data[at + 8 : at + 8 + n])
    except ValueError:
        return None
    at += 8 + n
    if at + 8 > len(data):
        return None
    (n,) = struct.unpack_from("<Q", data, at)  # the npm snapshot
    at += 8 + n
    found = _vfs_header(data, at)
    if found is None:
        return BundleParts(problems=["a Deno 2.1+ data section whose VFS was not found"])
    vfs_at, json_len, files_len = found
    vfs = json.loads(data[vfs_at + 8 : vfs_at + 8 + json_len])
    blob_at = vfs_at + 16 + json_len
    parts = BundleParts()
    _vfs_files(vfs, "", data[blob_at : blob_at + files_len], parts)
    stores = vfs_at - at
    if stores > 16:  # empty specifier, redirect and remote-module stores take 12-16 bytes
        parts.problems.append(f"{stores} bytes of remote (https / jsr) modules not read")
    entry = metadata.get("entrypoint_key") if isinstance(metadata, dict) else None
    parts.detail = f"Deno executable (Deno 2.1+, entry {entry}): {len(parts.files)} files"
    parts.span = (start, blob_at + files_len + len(MAGIC))
    return parts


def _vfs_header(data: bytes, at: int) -> tuple[int, int, int] | None:
    """(position, JSON length, files length) of the VFS: the one whose lengths end exactly at
    the closing magic."""
    for m in re.finditer(rb"[\[{][\[{\"]", data[at : at + _MAX_JSON]):
        q = at + m.start() - 8
        if q < at:
            continue
        (json_len,) = struct.unpack_from("<Q", data, q)
        end_json = q + 8 + json_len
        if json_len > _MAX_JSON or end_json + 8 > len(data):
            continue
        (files_len,) = struct.unpack_from("<Q", data, end_json)
        close = end_json + 8 + files_len
        if data[close : close + 8] == MAGIC:
            try:
                json.loads(data[q + 8 : end_json])
            except ValueError:
                continue
            return q, json_len, files_len
    return None


def _vfs_files(node: Any, prefix: str, blob: bytes, parts: BundleParts) -> None:
    """Every file in a VFS JSON tree, its original bytes from `blob`."""
    stack: list[tuple[Any, str]] = [(node, prefix)]
    while stack and len(parts.files) < _MAX_FILES:
        item, path = stack.pop()
        if isinstance(item, list):
            stack.extend((x, path) for x in reversed(item))
            continue
        if not isinstance(item, dict):
            continue
        if "Dir" in item or "File" in item:
            kind = "Dir" if "Dir" in item else "File"
            body = item[kind]
            if not isinstance(body, dict):
                continue
            name = body.get("n", body.get("name", ""))
            here = f"{path}/{name}" if path and name else (name or path)
            if kind == "Dir":
                stack.append((body.get("e", body.get("entries", [])), here))
            else:
                span = _span(body)
                if span is None or span[0] + span[1] > len(blob):
                    parts.problems.append(f"{here}: no readable offset")
                    continue
                parts.files.append((here, blob[span[0] : span[0] + span[1]]))
        elif "n" in item or "name" in item:  # the 2.1 root directory itself
            name = item.get("n", item.get("name", ""))
            here = f"{path}/{name}" if path and name else (name or path)
            stack.append((item.get("e", item.get("entries", [])), here))


def _span(body: dict[str, Any]) -> tuple[int, int] | None:
    o = body.get("o")
    if isinstance(o, list) and len(o) == 2 and all(isinstance(x, int) for x in o):
        return o[0], o[1]
    if isinstance(o, dict) and isinstance(o.get("o"), int) and isinstance(o.get("l"), int):
        return o["o"], o["l"]
    if isinstance(body.get("offset"), int) and isinstance(body.get("len"), int):
        return body["offset"], body["len"]
    return None
