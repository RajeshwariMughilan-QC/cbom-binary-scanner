"""RubyGems package metadata: the files `gem build` writes beside a gem's code (dossier 0034).

A `.gem` is a plain tar of `metadata.gz` (the gem's specification as YAML), `data.tar.gz` (its
files, which the extractor opens) and `checksums.yaml.gz` (digests of those two). Two uses,
as for a jar's `META-INF/` (managed/jar_metadata.py):
* They are known files, not unreadable ones, so they raise no `unrecognizedFormat` gap.
* `metadata.gz` names the gem. RubyGems writes it from the specification it built
  (`Gem::Package#add_metadata`: `@spec.to_yaml`), so its `name` and `version` are the gem's own.

Only the two top-level scalars are read, line by line, from at most `_MAX_METADATA_BYTES` of
decompressed text; the YAML (with its `!ruby/object` tags) is never loaded as objects.
"""

from __future__ import annotations

import re
import zlib
from typing import TYPE_CHECKING

from cbom_binary_scanner._internal.evidence import Confidence

if TYPE_CHECKING:  # composition.scanner imports the router, which imports this module
    from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint

METADATA = "metadata.gz"
_KNOWN = frozenset({METADATA, "checksums.yaml.gz"})
# Real specifications are a few KiB; a long file list can reach a few hundred.
_MAX_METADATA_BYTES = 4 * 1024**2
_NAME = re.compile(r"^name:\s*(.+?)\s*$")
_VERSION_OBJECT = re.compile(r"^version:\s*!ruby/object:Gem::Version\s*$")
_INNER_VERSION = re.compile(r"^\s+version:\s*(.+?)\s*$")


def is_gem_member(parts: tuple[str, ...]) -> bool:
    """True for `<x>.gem!/metadata.gz` or `<x>.gem!/checksums.yaml.gz`."""
    return len(parts) >= 2 and parts[-2].lower().endswith(".gem") and parts[-1] in _KNOWN


def _scalar(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def library_from_metadata(compressed: bytes) -> LibraryFingerprint | None:
    from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint

    try:
        stream = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        raw = stream.decompress(compressed, _MAX_METADATA_BYTES)
    except zlib.error:
        return None
    name = version = ""
    lines = raw.decode("utf-8", errors="replace").splitlines()
    for i, line in enumerate(lines):
        if not name and (m := _NAME.match(line)) is not None:
            name = _scalar(m.group(1))
        elif not version and _VERSION_OBJECT.match(line) and i + 1 < len(lines):
            inner = _INNER_VERSION.match(lines[i + 1])
            version = _scalar(inner.group(1)) if inner is not None else ""
    if not name:
        return None
    return LibraryFingerprint(
        name=name,
        ecosystem="gem",
        version=version or None,
        # RubyGems writes the file from the specification of the gem it packed.
        confidence=Confidence.VERY_HIGH,
        source="gem_metadata",
    )
