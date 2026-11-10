"""Nuitka-compiled executables (dossier 0024, section 3.3; decision 2: format facts confirmed on
our own builds -- Nuitka 4.3.5, CPython 3.12, Linux -- not read from Nuitka's AGPL sources).

**Onefile payload.** In the executable's read-only data: `KA`, then `Y` (one zstd frame) or `X`
(stored), then entries -- a NUL-terminated UTF-8 file name, one flag byte, a little-endian u64
size, the bytes -- up to an empty name. The first entry is the real program (`app.bin`), then
libpython and every extension module.

**Constants blob.** In the compiled program's read-only data: a u64, then sections -- a
NUL-terminated module name, a little-endian u32 size, that many bytes (a u16 count, then tagged
values) -- up to an empty name with size 0xFFFFFFFF. A section `.bytecode` holds modules kept as
bytecode; `-preLoad` / `-postLoad` sections are Nuitka's own. Of the value tags only the textual
ones are read here, as tokens: `a` + NUL-terminated identifier (an attribute or name the module
uses) and `u` + NUL-terminated text. Nothing else in the encoding is relied on.

Compiled modules keep no bytecode, so which constant went to which call is not recoverable here
(that needs the machine code: a later, Ghidra-based module, decision 7). A module's names give
**candidates**: a rule whose API names appear in the module (`hashlib` + `sha256`), a text that
names a hash or curve. They are reported as references, never as call sites with values.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from cbom_binary_scanner._internal.python.errors import PythonFormatError

if TYPE_CHECKING:
    from cbom_binary_scanner._internal.ingest.python_bundle import BundleParts

MAX_PAYLOAD = 2 * 1024**3
MAX_ENTRIES = 100_000
_ZSTD = b"\x28\xb5\x2f\xfd"
_IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{0,127}")
_TERMINATOR = 0xFFFFFFFF


@dataclass(frozen=True)
class PayloadEntry:
    name: str
    flags: int
    data: bytes


def _payload_start(data: bytes) -> tuple[int, bool] | None:
    """(offset just past `KAY` / `KAX`, compressed) of a payload whose first entry parses."""
    for marker, compressed in ((b"KAY" + _ZSTD, True), (b"KAX", False)):
        pos = 0
        while (found := data.find(marker, pos)) >= 0:
            pos = found + 1
            start = found + 3
            if compressed or _plausible_entry(data, start):
                return start, compressed
    return None


def _plausible_entry(data: bytes, start: int) -> bool:
    end = data.find(b"\0", start, start + 1024)
    return end > start and all(32 <= b < 127 for b in data[start:end]) and end + 10 <= len(data)


def _decompress(data: bytes, start: int, limit: int) -> bytes:
    try:
        import zstandard
    except ImportError as exc:  # pragma: no cover - the `archives` extra provides it
        raise PythonFormatError(
            "Nuitka onefile payload is zstd; zstandard is not installed"
        ) from exc
    try:
        reader = zstandard.ZstdDecompressor().stream_reader(memoryview(data)[start:])
        out = reader.read(limit + 1)
    except zstandard.ZstdError as exc:
        raise PythonFormatError(f"bad zstd payload: {exc}") from exc
    if len(out) > limit:
        raise PythonFormatError(f"Nuitka payload larger than {limit} bytes")
    return bytes(out)


def payload_entries(data: bytes, limit: int = MAX_PAYLOAD) -> list[PayloadEntry] | None:
    """The onefile payload's files, or None if `data` has no payload."""
    found = _payload_start(data)
    if found is None:
        return None
    start, compressed = found
    body = _decompress(data, start, limit) if compressed else data[start:]
    out: list[PayloadEntry] = []
    pos = 0
    while True:
        end = body.find(b"\0", pos, pos + 4096)
        if end < 0:
            raise PythonFormatError("Nuitka payload entry name not terminated")
        if end == pos:
            return out
        if end + 10 > len(body) or len(out) >= MAX_ENTRIES:
            raise PythonFormatError("Nuitka payload truncated")
        name = body[pos:end].decode("utf-8", "replace")
        flags = body[end + 1]
        (size,) = struct.unpack_from("<Q", body, end + 2)
        begin = end + 10
        if begin + size > len(body):
            raise PythonFormatError(f"Nuitka payload entry {name!r} out of bounds")
        out.append(PayloadEntry(name, flags, body[begin : begin + size]))
        pos = begin + size


def nuitka_parts(data: bytes) -> BundleParts | None:
    from cbom_binary_scanner._internal.ingest.python_bundle import (
        NUITKA,
        BundlePart,
        BundleParts,
    )

    entries = payload_entries(data)
    if not entries:
        return None
    parts = [BundlePart(e.name, "", (lambda blob: lambda: blob)(e.data)) for e in entries]
    detail = f"Nuitka onefile payload: {len(entries)} files ({entries[0].name} first)"
    return BundleParts(NUITKA, detail, parts, [])


# --- the constants blob ------------------------------------------------------------------------


@dataclass
class ModuleConstants:
    name: str
    identifiers: set[str] = field(default_factory=set)
    texts: list[str] = field(default_factory=list)


def _walk(data: bytes, start: int) -> list[tuple[str, int, int]] | None:
    """Sections from `start` to the terminator: (name, payload offset, size); None if the bytes
    there are not a chain of sections."""
    out: list[tuple[str, int, int]] = []
    pos = start

    def ended() -> list[tuple[str, int, int]] | None:
        # Every section's values end with `.`: the blob ends where the next bytes are not a
        # section. Nuitka 2.x (our 2.5.1 builds) writes no terminator; 4.3.5 standalone builds
        # (crypto-bench pyparams, 2026-11-09) pad it by a byte (`00 00 ff ff ff ff`).
        last = out[-1] if out else None
        if last is not None and len(out) >= 2 and data[last[1] + last[2] - 1] == ord("."):
            return out
        return None

    while len(out) < MAX_ENTRIES:
        end = data.find(b"\0", pos, pos + 512)
        raw = data[pos:end] if end >= 0 else b""
        if end < 0 or end + 5 > len(data) or any(b < 32 or b > 126 for b in raw):
            return ended()
        (size,) = struct.unpack_from("<I", data, end + 1)
        if not raw and size == _TERMINATOR:
            return out
        if (not raw and size == 0) or end + 5 + size > len(data):
            return ended()  # zero padding (4.3.5 on CPython 3.10) or no section at all
        out.append((raw.decode("ascii"), end + 5, size))
        pos = end + 5 + size
    return None


def find_constants(data: bytes) -> list[ModuleConstants] | None:
    """The compiled modules' constants, or None if `data` holds no Nuitka constants blob. The
    blob is found by its `.bytecode` section (every build we made has one) and accepted only if
    its sections chain to the terminator."""
    pos = 0
    while (found := data.find(b".bytecode\0", pos)) >= 0:
        pos = found + 1
        sections = _walk(data, found)
        if sections is None or len(sections) < 2:
            continue
        return [
            _tokens(name, data[offset : offset + size])
            for name, offset, size in sections
            if name and name != ".bytecode" and not name.endswith(("-preLoad", "-postLoad"))
        ]
    return None


def _tokens(name: str, payload: bytes) -> ModuleConstants:
    module = ModuleConstants(name.lstrip("."))
    pos = 2
    while pos < len(payload):
        tag = payload[pos]
        if tag in (0x61, 0x75):  # 'a' identifier, 'u' text
            end = payload.find(b"\0", pos + 1, pos + 4097)
            raw = payload[pos + 1 : end] if end > 0 else b""
            if end > 0 and raw and all(32 <= b < 127 or b >= 0x80 for b in raw):
                if tag == 0x61 and _IDENT.fullmatch(raw):
                    module.identifiers.add(raw.decode("ascii"))
                    pos = end + 1
                    continue
                if tag == 0x75:
                    module.texts.append(raw.decode("utf-8", "replace"))
                    pos = end + 1
                    continue
        pos += 1
    return module


@dataclass(frozen=True)
class Candidate:
    module: str
    algorithm: str
    reason: str


def candidates(
    modules: Iterable[ModuleConstants],
    symbols: dict[str, str],
    text_names: dict[str, str],
    skip: Iterable[str] = (),
) -> list[Candidate]:
    """Per module: each rule symbol (`symbols`: dotted API -> its algorithm) whose last name the
    module holds, with the name before it (`hashlib` + `sha256`) or, for a distinctive class
    name (`AESGCM`, `PBKDF2HMAC`), alone; each text or identifier naming an algorithm
    (`text_names`)."""
    skipped = tuple(skip)
    out: list[Candidate] = []
    for module in modules:
        if module.name.split(".", 1)[0] in skipped:
            continue
        seen: set[str] = set()
        names = module.identifiers
        for symbol, algorithm in symbols.items():
            parts = symbol.split(".")
            last = parts[-1]
            if last not in names or algorithm in seen:
                continue
            before = parts[-2] if len(parts) > 1 else ""
            distinctive = len(last) >= 5 and any(c.isupper() for c in last[1:]) and last.isalnum()
            if before in names or distinctive:
                seen.add(algorithm)
                out.append(Candidate(module.name, algorithm, f"names {symbol}"))
        # Texts, and identifiers: Nuitka stores a short string that is a valid identifier
        # (`set_ecdh_curve("prime256v1")`) as one, beside attribute names (4.3.5 builds).
        for kind, items in (("text", module.texts), ("name", sorted(names))):
            for text in items:
                named = text_names.get(re.sub(r"[^a-z0-9_]", "", text.lower()))
                if named is not None and named not in seen:
                    seen.add(named)
                    out.append(Candidate(module.name, named, f"{kind} {text!r}"))
    return out
