"""`parse_openssl_config` against a real `[ssl_sect]`-shaped config block
using directive names confirmed against OpenSSL's own upstream
documentation this session (`doc/man3/SSL_CONF_cmd.pod`,
`doc/man5/config.pod`), fetched directly from github.com/openssl/openssl —
see `tests/fixtures/artifact_config/openssl_ssl_sect_excerpt.cnf`'s own
citation comment.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.openssl_config import parse_openssl_config

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"
_REAL_EXCERPT = _FIXTURES / "openssl_ssl_sect_excerpt.cnf"


def test_real_ssl_sect_fixture_yields_min_protocol_and_cipher_suites() -> None:
    text = _REAL_EXCERPT.read_text(encoding="utf-8")
    (result,) = parse_openssl_config(text)
    assert result.protocol_type == "tls"
    assert result.version == "TLSv1.2"
    assert "DEFAULT@SECLEVEL=2" in result.cipher_suites
    assert "TLS_AES_128_GCM_SHA256" in result.cipher_suites
    assert "TLS_AES_256_GCM_SHA384" in result.cipher_suites
    assert "TLS_CHACHA20_POLY1305_SHA256" in result.cipher_suites


def test_section_name_is_not_hardcoded() -> None:
    """Real deployments use `[system_default_sect]` just as often as
    `[ssl_sect]` — this project scans every section, not one fixed name."""
    text = "[system_default_sect]\nMinProtocol = TLSv1.3\n"
    (result,) = parse_openssl_config(text)
    assert result.version == "TLSv1.3"


def test_max_protocol_used_when_min_protocol_absent() -> None:
    text = "[ssl_sect]\nMaxProtocol = TLSv1.2\n"
    (result,) = parse_openssl_config(text)
    assert result.version == "TLSv1.2"


def test_section_with_no_relevant_keys_yields_nothing() -> None:
    text = "[unrelated_sect]\nSomeOtherKey = value\n"
    assert parse_openssl_config(text) == ()


def test_malformed_ini_yields_nothing_not_an_exception() -> None:
    assert parse_openssl_config("[unterminated section\nkey=value") == ()


def test_empty_text_yields_nothing() -> None:
    assert parse_openssl_config("") == ()
