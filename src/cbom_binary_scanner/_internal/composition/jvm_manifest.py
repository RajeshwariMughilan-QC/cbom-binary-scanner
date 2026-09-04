"""BouncyCastle version resolution via a real JAR manifest key, not a byte
regex — the JVM side of M5.

Parses ``META-INF/MANIFEST.MF``'s real ``key: value\\r\\n`` line format,
including OSGi/JAR-spec continuation lines (a line starting with a single
space is a continuation of the previous header's value — the same
tolerance ``managed/dotnet_metadata.py`` gives to its own structured binary
formats), and looks up ``Bundle-Version`` specifically.

**Why ``Bundle-Version`` and not ``Implementation-Version``**: confirmed by
direct inspection of the real, pinned ``bcprov-jdk18on-1.78.1.jar`` — its
manifest carries ``Bundle-Version: 1.78.1`` and has no
``Implementation-Version`` key at all (some other BC-family jars may differ
— this returns ``None``, never a guess, whenever ``Bundle-Version`` is
absent).
"""

from __future__ import annotations

_BUNDLE_VERSION_KEY = "Bundle-Version"
_CONTINUATION_PREFIX = " "  # a single leading space marks a folded continuation line


def _unfold_lines(text: str) -> list[str]:
    """Joins a manifest's physical lines back into logical header lines per
    the JAR/OSGi manifest spec: a physical line starting with exactly one
    space is a continuation of the previous logical line (the leading space
    itself is not part of the value)."""
    logical_lines: list[str] = []
    for physical_line in text.split("\r\n" if "\r\n" in text else "\n"):
        if physical_line.startswith(_CONTINUATION_PREFIX) and logical_lines:
            logical_lines[-1] += physical_line[1:]
        else:
            logical_lines.append(physical_line)
    return logical_lines


def find_bouncycastle_version(manifest_bytes: bytes) -> str | None:
    """Returns the real ``Bundle-Version`` value from ``manifest_bytes``
    (the raw bytes of a ``META-INF/MANIFEST.MF`` entry), or ``None`` if the
    manifest doesn't parse as UTF-8/ASCII text or has no ``Bundle-Version``
    header — never a guessed fallback."""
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
