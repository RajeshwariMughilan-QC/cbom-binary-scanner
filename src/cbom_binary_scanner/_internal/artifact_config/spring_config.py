"""Spring Security XML password-encoder detection and Spring Boot
`application.properties`/`.yml` TLS config parsing (M4 Stage 3).

**Spring Security XML**: pattern-matches `class="org.springframework.
security.crypto.*"` against the real, fixed set of built-in encoder classes
(confirmed against Spring Security's own reference documentation, not
guessed) — `bcrypt.BCryptPasswordEncoder`, `password.NoOpPasswordEncoder`
(a real, genuine finding: plaintext password storage), `scrypt.
SCryptPasswordEncoder`, `password.Pbkdf2PasswordEncoder`, `password.
StandardPasswordEncoder` (deprecated single-SHA-256, itself a real
weak-algorithm finding), `factory.PasswordEncoderFactories` / `password.
DelegatingPasswordEncoder`. These are genuine *algorithm* claims — "this app
uses `NoOpPasswordEncoder`" is exactly a `SpecificAlgorithm` hypothesis, not
a new hypothesis type.

**Spring Boot `server.ssl.*` TLS config**: a closed, real, documented
property-key set (confirmed against Spring Boot's own
`application-properties.html` reference) — `server.ssl.protocol`,
`server.ssl.enabled-protocols`, `server.ssl.ciphers`, `server.ssl.
key-store-type`, `server.ssl.certificate`/`certificate-private-key`
(PEM-based config, Spring Boot 2.7+). `.properties` via a small
`key=value` line reader; `.yml` via `pyyaml`'s `yaml.safe_load` (never the
unsafe loader) behind the same optional-dependency/`CoverageFlag` degrade
pattern `certificates.py`/`keystores.py` use for `cryptography`/`pyjks`.
"""

from __future__ import annotations

import importlib.util

import defusedxml.ElementTree as SafeElementTree
from defusedxml.common import DefusedXmlException

from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm

# Real, fixed Spring Security built-in `PasswordEncoder` class names (fully
# qualified) -> the algorithm name this project reports. Not exhaustive of
# every JCA algorithm Spring Security could theoretically be configured
# with — exhaustive of Spring Security's own *built-in* encoder classes,
# which is the real, closed, citable surface this phase targets.
_PASSWORD_ENCODER_CLASSES: dict[str, str] = {
    "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder": "BCrypt",
    "org.springframework.security.crypto.password.NoOpPasswordEncoder": (
        "plaintext (NoOpPasswordEncoder)"
    ),
    "org.springframework.security.crypto.scrypt.SCryptPasswordEncoder": "SCrypt",
    "org.springframework.security.crypto.password.Pbkdf2PasswordEncoder": "PBKDF2",
    "org.springframework.security.crypto.password.StandardPasswordEncoder": (
        "SHA-256 (StandardPasswordEncoder, deprecated)"
    ),
    "org.springframework.security.crypto.factory.PasswordEncoderFactories": (
        "DelegatingPasswordEncoder (factory)"
    ),
    "org.springframework.security.crypto.password.DelegatingPasswordEncoder": (
        "DelegatingPasswordEncoder"
    ),
}


def yaml_available() -> bool:
    return importlib.util.find_spec("yaml") is not None


def _local_name(tag: str) -> str:
    """Strips a Clark-notation namespace (`{uri}localname`) — a real Spring
    beans XML file's root nearly always carries the default
    `xmlns="http://www.springframework.org/schema/beans"` namespace, which
    `ElementTree` folds into the tag itself rather than exposing separately."""
    return tag.rsplit("}", 1)[-1]


def parse_spring_security_xml(xml_text: str) -> tuple[SpecificAlgorithm, ...]:
    """Walks every element with a `class` attribute matching the real
    built-in encoder table above. Returns an empty tuple — never raises —
    on malformed/hostile XML, a non-`<beans>` root, or a document with no
    matching bean at all."""
    try:
        root = SafeElementTree.fromstring(xml_text)
    except DefusedXmlException:
        return ()
    except SafeElementTree.ParseError:
        return ()

    if _local_name(root.tag) != "beans":
        return ()

    findings: list[SpecificAlgorithm] = []
    for element in root.iter():
        class_name = element.get("class")
        if class_name in _PASSWORD_ENCODER_CLASSES:
            findings.append(SpecificAlgorithm(name=_PASSWORD_ENCODER_CLASSES[class_name]))
    return tuple(findings)


_PROPERTIES_KEYS = {
    "protocol": "server.ssl.protocol",
    "enabled-protocols": "server.ssl.enabled-protocols",
    "ciphers": "server.ssl.ciphers",
    "key-store-type": "server.ssl.key-store-type",
    "certificate": "server.ssl.certificate",
    "certificate-private-key": "server.ssl.certificate-private-key",
}


def _read_properties_ssl_keys(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!")) or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        for short_name, full_key in _PROPERTIES_KEYS.items():
            if key == full_key:
                values[short_name] = value.strip()
    return values


def _read_yaml_ssl_keys(text: str) -> dict[str, object] | None:
    if not yaml_available():
        return None
    import yaml

    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(document, dict):
        return {}

    server = document.get("server")
    if not isinstance(server, dict):
        return {}
    ssl = server.get("ssl")
    if not isinstance(ssl, dict):
        return {}

    values: dict[str, object] = {}
    for short_name in _PROPERTIES_KEYS:
        if short_name in ssl:
            values[short_name] = ssl[short_name]
    return values


def _as_cipher_suite_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    return ()


def parse_spring_boot_ssl_properties(text: str, *, is_yaml: bool) -> tuple[ProtocolConfig, ...]:
    """Normalizes `.properties` and `.yml` to the same `ProtocolConfig`
    shape. Returns an empty tuple when none of the real `server.ssl.*` keys
    are present, or (for `.yml`) when `pyyaml` isn't installed — the caller
    distinguishes "not this format" from "recognized YAML, missing library"
    via `yaml_available()`."""
    values: dict[str, object] | None = (
        _read_yaml_ssl_keys(text) if is_yaml else dict(_read_properties_ssl_keys(text))
    )

    if not values:
        return ()

    protocol = values.get("protocol")
    enabled_protocols = _as_cipher_suite_tuple(values.get("enabled-protocols"))
    ciphers = _as_cipher_suite_tuple(values.get("ciphers"))

    version = str(protocol) if protocol else (enabled_protocols[-1] if enabled_protocols else None)
    return (ProtocolConfig(protocol_type="tls", version=version, cipher_suites=ciphers),)
