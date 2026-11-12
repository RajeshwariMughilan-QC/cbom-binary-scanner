"""Which script language a file is (dossier 0034): by its name's extension, or a shebang.

`.d.ts` declaration files hold no code. A file must be text: the binary-control-byte check is
the Python reader's (`python/source.py`)."""

from __future__ import annotations

import re

MAX_SCRIPT_BYTES = 8 * 1024 * 1024
_EXTENSIONS = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".mts": "javascript", ".cts": "javascript", ".tsx": "javascript",
    ".php": "php", ".phtml": "php", ".inc": "php",
    ".rb": "ruby", ".rake": "ruby", ".gemspec": "ruby",
}  # fmt: skip
_SHEBANG = re.compile(rb"^#![^\n]*\b(node|nodejs|deno|bun|php|ruby)\b")
_SHEBANG_LANGUAGE = {
    b"node": "javascript", b"nodejs": "javascript", b"deno": "javascript", b"bun": "javascript",
    b"php": "php", b"ruby": "ruby",
}  # fmt: skip
_BINARY = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")


def script_language(name: str, head: bytes) -> str | None:
    """ "javascript" / "php" / "ruby", or None. `head`: the file's first bytes."""
    lower = name.lower()
    if lower.endswith(".d.ts") or _BINARY.search(head[:65536]):
        return None
    for suffix, language in _EXTENSIONS.items():
        if lower.endswith(suffix):
            return language
    m = _SHEBANG.match(head[:256])
    return _SHEBANG_LANGUAGE[m.group(1)] if m else None
