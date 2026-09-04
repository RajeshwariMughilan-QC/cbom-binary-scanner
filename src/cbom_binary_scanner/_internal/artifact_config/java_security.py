r"""`java.security`'s `jdk.tls.disabledAlgorithms`/`jdk.certpath.disabledAlgorithms`
directive parsing (M4 Stage 2). The real key format (confirmed against a
real OpenJDK 17 distribution's own `conf/security/java.security` before
coding, not guessed — see `tests/fixtures/artifact_config/java_security_excerpt.txt`
for the exact, cited lines this was verified against): a Java properties-file
`key=value1, value2, value3 \` entry, continued across lines with a trailing
backslash, whose comma-separated value list mixes plain algorithm/protocol
names (`SSLv3`, `RC4`, `MD5withRSA`) with constraint expressions
(`RSA keySize < 1024`, `SHA1 jdkCA & usage TLSServer`) — none of which
contain a literal comma themselves, so a top-level comma split is sufficient
(confirmed against the real fixture; no new parsing library needed).
"""

from __future__ import annotations

from cbom_binary_scanner._internal.evidence import ProtocolConfig

_DISABLED_ALGORITHM_KEYS = ("jdk.tls.disabledAlgorithms", "jdk.certpath.disabledAlgorithms")


def _logical_lines(text: str) -> list[str]:
    """Joins backslash-continued Java properties-file lines into one logical
    line each, dropping comment (`#`/`!`) and blank lines — never inside an
    in-progress continuation, since a real `java.security` file never
    comments out a continuation line mid-value."""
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
    """One `ProtocolConfig` per disabled-algorithms directive actually
    present (`jdk.tls.disabledAlgorithms` and/or
    `jdk.certpath.disabledAlgorithms`), each carrying every comma-separated
    entry verbatim in `cipher_suites` — up to two records, zero if neither
    key is present (an ordinary, non-`java.security` text file)."""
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
