r"""`java.security` parser for the disabled-algorithms keys (M4 Stage 2).

Keys: `jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`.

Values are Java properties: comma-separated, continued with a trailing `\`.
Entries never contain commas, so a top-level split is enough.
Format checked against OpenJDK 17 (`tests/fixtures/artifact_config/java_security_excerpt.txt`).
"""

from __future__ import annotations

from cbom_binary_scanner._internal.evidence import ProtocolConfig

_DISABLED_ALGORITHM_KEYS = ("jdk.tls.disabledAlgorithms", "jdk.certpath.disabledAlgorithms")


def _logical_lines(text: str) -> list[str]:
    r"""Join `\`-continued lines; drop blank and `#`/`!` comment lines."""
    lines: list[str] = []
    buffer = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith(("#", "!"))):
            continue
        content = raw_line.rstrip()
        if content.endswith("\\"):
            buffer += content[:-1].strip() + " "
            continue
        buffer += stripped
        lines.append(buffer)
        buffer = ""
    if buffer:
        lines.append(buffer)
    return lines


def _find_property(logical_lines: list[str], key: str) -> str | None:
    prefix = f"{key}="
    for line in logical_lines:
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


def parse_java_security_policy(text: str) -> tuple[ProtocolConfig, ...]:
    """One `ProtocolConfig` per disabled-algorithms key present (0-2), entries kept verbatim."""
    logical_lines = _logical_lines(text)
    results: list[ProtocolConfig] = []
    for key in _DISABLED_ALGORITHM_KEYS:
        value = _find_property(logical_lines, key)
        if value is None:
            continue
        entries = tuple(entry.strip() for entry in value.split(",") if entry.strip())
        if entries:
            results.append(ProtocolConfig(protocol_type="tls", version=None, cipher_suites=entries))
    return tuple(results)
