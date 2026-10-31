"""BouncyCastle version from a JAR's `META-INF/MANIFEST.MF` (M5, JVM side).

Reads `Bundle-Version`; the pinned `bcprov-jdk18on-1.78.1.jar` has no
`Implementation-Version`. Continuation lines (leading single space) are joined.
"""

from __future__ import annotations

_BUNDLE_VERSION_KEY = "Bundle-Version"
_CONTINUATION_PREFIX = " "  # a single leading space marks a folded continuation line


def _unfold_lines(text: str) -> list[str]:
    """Join manifest continuation lines (leading single space) into logical lines."""
    logical_lines: list[str] = []
    for physical_line in text.split("\r\n" if "\r\n" in text else "\n"):
        if physical_line.startswith(_CONTINUATION_PREFIX) and logical_lines:
            logical_lines[-1] += physical_line[1:]
        else:
            logical_lines.append(physical_line)
    return logical_lines


def find_bouncycastle_version(manifest_bytes: bytes) -> str | None:
    """`Bundle-Version` from manifest bytes, or `None` if absent or not text."""
    try:
        text = manifest_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None

    for logical_line in _unfold_lines(text):
        if ":" not in logical_line:
            continue
        key, _, value = logical_line.partition(":")
        if key.strip() == _BUNDLE_VERSION_KEY:
            return value.strip()
    return None
