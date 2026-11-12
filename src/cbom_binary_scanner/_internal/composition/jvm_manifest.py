"""BouncyCastle version from a JAR's `META-INF/MANIFEST.MF` (M5, JVM side).

Reads `Bundle-Version`; the pinned `bcprov-jdk18on-1.78.1.jar` has no
`Implementation-Version`. Continuation lines (leading single space) are joined.
"""

from __future__ import annotations

import re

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


_BC_SYMBOLIC_NAME = re.compile(r"^bc(prov|pkix|util|tls|pg|mail|jmail|fips|pqc)\b", re.IGNORECASE)


def _is_bouncycastle(headers: dict[str, str]) -> bool:
    """Every OSGi bundle has a `Bundle-Version` (Jackson, Guava, ...); only one that says it is
    BouncyCastle gives BouncyCastle's version.

    The real bcprov jar says `Bundle-SymbolicName: bcprov`."""
    symbolic = headers.get("Bundle-SymbolicName", "").split(";", 1)[0].strip()
    if _BC_SYMBOLIC_NAME.match(symbolic) or "bouncycastle" in symbolic.lower():
        return True
    names = " ".join(
        headers.get(k, "") for k in ("Bundle-Name", "Bundle-Vendor", "Implementation-Vendor")
    )
    if "bouncy" in names.lower():
        return True
    return "org.bouncycastle" in headers.get("Export-Package", "")


def find_bouncycastle_version(manifest_bytes: bytes) -> str | None:
    """`Bundle-Version` from a BouncyCastle jar's manifest bytes, or `None` if absent, not
    text, or the manifest is some other bundle's."""
    try:
        text = manifest_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None

    headers: dict[str, str] = {}
    for logical_line in _unfold_lines(text):
        if ":" not in logical_line:
            continue
        key, _, value = logical_line.partition(":")
        headers.setdefault(key.strip(), value.strip())
    if _BUNDLE_VERSION_KEY not in headers or not _is_bouncycastle(headers):
        return None
    return headers[_BUNDLE_VERSION_KEY]
