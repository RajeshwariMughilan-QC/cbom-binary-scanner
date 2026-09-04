"""`parse_java_security_policy` against a real excerpt copied verbatim from
a real OpenJDK 17.0.16 (Eclipse Adoptium/Temurin) distribution's own
`conf/security/java.security` file — `tests/fixtures/artifact_config/
java_security_excerpt.txt` cites the exact lines and their real line
numbers in that file.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.java_security import (
    parse_java_security_policy,
)

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"
_REAL_EXCERPT = _FIXTURES / "java_security_excerpt.txt"


def test_real_openjdk_excerpt_yields_both_disabled_algorithms_directives() -> None:
    text = _REAL_EXCERPT.read_text(encoding="utf-8")
    results = parse_java_security_policy(text)
    assert len(results) == 2

    by_entries = {frozenset(r.cipher_suites): r for r in results}
    certpath = next(r for r in results if "MD2" in r.cipher_suites)
    tls = next(r for r in results if "SSLv3" in r.cipher_suites)
    assert certpath is not tls

    assert "MD5" in certpath.cipher_suites
    assert "RSA keySize < 1024" in certpath.cipher_suites
    assert "SHA1 usage SignedJAR & denyAfter 2019-01-01" in certpath.cipher_suites

    assert "TLSv1" in tls.cipher_suites
    assert "TLSv1.1" in tls.cipher_suites
    assert "RC4" in tls.cipher_suites
    assert "DES" in tls.cipher_suites
    assert "MD5withRSA" in tls.cipher_suites
    assert "EC keySize < 224" in tls.cipher_suites
    assert "ECDH" in tls.cipher_suites  # the continuation line's last entry

    for record in results:
        assert record.protocol_type == "tls"
        assert record.version is None
    assert by_entries  # sanity: dict built without KeyError


def test_no_disabled_algorithms_key_yields_nothing() -> None:
    text = "# just a comment\nsome.other.key=value\n"
    assert parse_java_security_policy(text) == ()


def test_continuation_lines_are_joined_correctly() -> None:
    text = "jdk.tls.disabledAlgorithms=A, B, \\\n    C, D\n"
    (result,) = parse_java_security_policy(text)
    assert result.cipher_suites == ("A", "B", "C", "D")


def test_empty_text_yields_nothing() -> None:
    assert parse_java_security_policy("") == ()
