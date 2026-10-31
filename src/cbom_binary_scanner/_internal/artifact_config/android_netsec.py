"""Android Network Security Config XML parser (M4 Stage 3).

Elements read: `<base-config>`, `<domain-config cleartextTrafficPermitted>`,
`<trust-anchors><certificates src>`, `<pin-set><pin digest>`, `<debug-overrides>`.

The file comes from an untrusted APK, so it is parsed with `defusedxml`
(XXE and billion-laughs safe).
"""

from __future__ import annotations

import defusedxml.ElementTree as SafeElementTree
from defusedxml.common import DefusedXmlException

from cbom_binary_scanner._internal.evidence import ProtocolConfig, RelatedCryptoMaterial

_NetsecFinding = ProtocolConfig | RelatedCryptoMaterial


def parse_network_security_config(xml_text: str) -> tuple[_NetsecFinding, ...]:
    """Find cleartext permissions, trust-anchor sources and pin digests anywhere in the tree.

    A `user` trust anchor is reported because a device user can add a CA.
    Returns an empty tuple on malformed XML or a missing `<network-security-config>` root."""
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
