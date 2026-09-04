"""Android Network Security Config XML parsing (M4 Stage 3) — real elements
confirmed against Android's own developer documentation before coding:
`<network-security-config>` root; `<base-config>`/`<domain-config
cleartextTrafficPermitted="...">` (with nested `<domain
includeSubdomains="...">` entries); `<trust-anchors><certificates
src="system|user|@raw/...">`; `<pin-set expiration="...">` with `<pin
digest="SHA-256">...</pin>` entries; `<debug-overrides>`.

Uses `defusedxml.ElementTree` (a one-line swap for stdlib
`xml.etree.ElementTree`) — this file is untrusted input (an APK's bundled
config, not developer-controlled source), so XXE/billion-laughs protection
is not optional here the way it would be for e.g. a `pyproject.toml` this
project's own tooling reads.
"""

from __future__ import annotations

import defusedxml.ElementTree as SafeElementTree
from defusedxml.common import DefusedXmlException

from cbom_binary_scanner._internal.evidence import ProtocolConfig, RelatedCryptoMaterial

_NetsecFinding = ProtocolConfig | RelatedCryptoMaterial


def parse_network_security_config(xml_text: str) -> tuple[_NetsecFinding, ...]:
    """Walks the whole tree (not just direct children — a real config nests
    `<domain-config>` inside `<network-security-config>`, and `<pin>`/
    `<certificates>` several levels deep) for the three real finding shapes:
    `cleartextTrafficPermitted` (a genuine "does this app allow plaintext
    HTTP" fact), a trust-anchor's `src` (`user`-sourced trust is a real
    MITM-risk finding — a device user or an installed profile can add a CA
    a real attacker controls), and a pinned certificate's `digest`. Returns
    an empty tuple — never raises — on malformed/hostile XML or a document
    with no `<network-security-config>` root at all (an honest "not this
    format", not a false positive)."""
    try:
        root = SafeElementTree.fromstring(xml_text)
    except DefusedXmlException:
        return ()
    except SafeElementTree.ParseError:
        return ()

    if root.tag != "network-security-config":
        return ()

    findings: list[_NetsecFinding] = []

    for config_element in root.iter():
        if config_element.tag not in ("base-config", "domain-config", "debug-overrides"):
            continue
        cleartext = config_element.get("cleartextTrafficPermitted")
        if cleartext is not None:
            findings.append(
                ProtocolConfig(
                    protocol_type="tls",
                    version=None,
                    cipher_suites=(f"cleartextTrafficPermitted={cleartext}",),
                )
            )

    for certificates_element in root.iter("certificates"):
        src = certificates_element.get("src")
        if src is not None:
            findings.append(
                ProtocolConfig(
                    protocol_type="tls", version=None, cipher_suites=(f"trust-anchor-src={src}",)
                )
            )

    for pin_element in root.iter("pin"):
        digest = pin_element.get("digest")
        findings.append(
            RelatedCryptoMaterial(material_type="digest", size_bits=None, format=digest)
        )

    return tuple(findings)
