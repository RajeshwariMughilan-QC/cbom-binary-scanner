"""`parse_network_security_config` against a real fixture built from three
separate, real examples on Android's own developer documentation
(developer.android.com/privacy-and-security/security-config, fetched this
session) — see `tests/fixtures/artifact_config/network_security_config.xml`'s
own citation comment for exactly which real excerpt each element came from.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.android_netsec import (
    parse_network_security_config,
)
from cbom_binary_scanner._internal.evidence import ProtocolConfig, RelatedCryptoMaterial

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"
_REAL_FIXTURE = _FIXTURES / "network_security_config.xml"


def test_real_fixture_parses_cleartext_trust_anchor_and_pin_findings() -> None:
    text = _REAL_FIXTURE.read_text(encoding="utf-8")
    findings = parse_network_security_config(text)

    protocol_findings = [f for f in findings if isinstance(f, ProtocolConfig)]
    digest_findings = [f for f in findings if isinstance(f, RelatedCryptoMaterial)]

    cleartext_values = {
        f.cipher_suites[0]
        for f in protocol_findings
        if "cleartextTrafficPermitted" in f.cipher_suites[0]
    }
    assert "cleartextTrafficPermitted=false" in cleartext_values
    assert "cleartextTrafficPermitted=true" in cleartext_values

    trust_anchor_values = {
        f.cipher_suites[0] for f in protocol_findings if "trust-anchor-src" in f.cipher_suites[0]
    }
    assert "trust-anchor-src=system" in trust_anchor_values
    assert "trust-anchor-src=user" in trust_anchor_values

    assert len(digest_findings) == 2
    assert all(f.material_type == "digest" for f in digest_findings)
    assert all(f.format == "SHA-256" for f in digest_findings)


def test_no_base_or_domain_config_yields_nothing() -> None:
    text = "<network-security-config></network-security-config>"
    assert parse_network_security_config(text) == ()


def test_non_netsec_root_yields_nothing() -> None:
    text = "<some-other-root><base-config cleartextTrafficPermitted='true'/></some-other-root>"
    assert parse_network_security_config(text) == ()


def test_malformed_xml_yields_nothing_not_an_exception() -> None:
    assert parse_network_security_config("<network-security-config><unterminated") == ()


def test_billion_laughs_style_entity_expansion_is_rejected_not_crashed() -> None:
    """The one place this project's own XXE/billion-laughs protection
    (`defusedxml`) is actually load-bearing: untrusted XML input, unlike a
    developer-controlled config file."""
    bomb = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE lolz [<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
        "<network-security-config>&lol2;</network-security-config>"
    )
    assert parse_network_security_config(bomb) == ()
