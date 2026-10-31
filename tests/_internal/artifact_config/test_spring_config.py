"""Tests for Spring Security XML and Spring Boot `server.ssl.*` parsing.

Fixtures: a `BCryptPasswordEncoder` bean, a `NoOpPasswordEncoder` bean, and a
`.properties`/`.yml` pair; names checked against the Spring reference docs.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.spring_config import (
    parse_spring_boot_ssl_properties,
    parse_spring_security_xml,
)

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"
_BCRYPT_XML = _FIXTURES / "spring_security_bcrypt.xml"
_NOOP_XML = _FIXTURES / "spring_security_noop.xml"
_PROPERTIES = _FIXTURES / "application.properties"
_YAML = _FIXTURES / "application.yml"


def test_real_bcrypt_fixture_yields_a_specific_algorithm_finding() -> None:
    text = _BCRYPT_XML.read_text(encoding="utf-8")
    (finding,) = parse_spring_security_xml(text)
    assert finding.name == "BCrypt"


def test_real_noop_fixture_yields_the_weak_algorithm_finding() -> None:
    """`NoOpPasswordEncoder` (plaintext passwords) is reported."""
    text = _NOOP_XML.read_text(encoding="utf-8")
    (finding,) = parse_spring_security_xml(text)
    assert "plaintext" in finding.name
    assert "NoOpPasswordEncoder" in finding.name


def test_non_beans_root_yields_nothing() -> None:
    text = '<other class="org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder"/>'
    assert parse_spring_security_xml(text) == ()


def test_unrelated_bean_class_yields_nothing() -> None:
    text = '<beans><bean class="com.example.SomeOtherClass"/></beans>'
    assert parse_spring_security_xml(text) == ()


def test_malformed_xml_yields_nothing_not_an_exception() -> None:
    assert parse_spring_security_xml("<beans><unterminated") == ()


def test_properties_and_yaml_normalize_to_the_same_protocol_config_shape() -> None:
    """`.properties` and `.yml` with the same settings give the same `ProtocolConfig`."""
    properties_text = _PROPERTIES.read_text(encoding="utf-8")
    yaml_text = _YAML.read_text(encoding="utf-8")

    (from_properties,) = parse_spring_boot_ssl_properties(properties_text, is_yaml=False)
    (from_yaml,) = parse_spring_boot_ssl_properties(yaml_text, is_yaml=True)

    assert from_properties.protocol_type == from_yaml.protocol_type == "tls"
    assert from_properties.version == from_yaml.version == "TLSv1.3"
    assert (
        set(from_properties.cipher_suites)
        == set(from_yaml.cipher_suites)
        == {
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
        }
    )


def test_properties_with_no_relevant_keys_yields_nothing() -> None:
    assert parse_spring_boot_ssl_properties("some.other.key=value\n", is_yaml=False) == ()


def test_yaml_with_no_server_ssl_block_yields_nothing() -> None:
    assert parse_spring_boot_ssl_properties("some:\n  other: value\n", is_yaml=True) == ()


def test_malformed_yaml_yields_nothing_not_an_exception() -> None:
    assert parse_spring_boot_ssl_properties("server: [unterminated", is_yaml=True) == ()
