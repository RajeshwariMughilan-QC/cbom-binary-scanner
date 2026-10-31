"""OpenSSL config (`openssl.cnf`) parser for TLS protocol range and ciphers (M4 Stage 2).

Directives (from OpenSSL's `SSL_CONF_cmd.pod`): `MinProtocol`, `MaxProtocol`,
`CipherString` (TLS 1.2 and below), `Ciphersuites` (TLS 1.3).
Section names vary in practice, so every INI section is scanned.
"""

from __future__ import annotations

import configparser

from cbom_binary_scanner._internal.evidence import ProtocolConfig

_MIN_PROTOCOL_KEY = "minprotocol"
_MAX_PROTOCOL_KEY = "maxprotocol"
_CIPHER_STRING_KEY = "cipherstring"
_CIPHERSUITES_KEY = "ciphersuites"
_RELEVANT_KEYS = (_MIN_PROTOCOL_KEY, _MAX_PROTOCOL_KEY, _CIPHER_STRING_KEY, _CIPHERSUITES_KEY)


def parse_openssl_config(text: str) -> tuple[ProtocolConfig, ...]:
    """One `ProtocolConfig` per section that sets any of the four directives.

    Option names are matched case-insensitively. Malformed INI returns an empty tuple."""
    parser = configparser.ConfigParser(strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return ()

    results: list[ProtocolConfig] = []
    for section in parser.sections():
        options = dict(parser.items(section))
        if not any(key in options for key in _RELEVANT_KEYS):
            continue
        version = options.get(_MIN_PROTOCOL_KEY) or options.get(_MAX_PROTOCOL_KEY)
        cipher_suites: list[str] = []
        for key in (_CIPHER_STRING_KEY, _CIPHERSUITES_KEY):
            value = options.get(key)
            if value:
                cipher_suites.extend(part.strip() for part in value.split(":") if part.strip())
        results.append(
            ProtocolConfig(protocol_type="tls", version=version, cipher_suites=tuple(cipher_suites))
        )
    return tuple(results)
