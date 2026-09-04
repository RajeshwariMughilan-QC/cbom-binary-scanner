"""OpenSSL config (`openssl.cnf`-shaped file) TLS min/max-protocol and
cipher-list parsing (M4 Stage 2). Real, cited directive names — confirmed
against OpenSSL's own upstream documentation (fetched and read this session,
not paraphrased): `doc/man3/SSL_CONF_cmd.pod` — "B<MinProtocol> ... sets the
minimum supported SSL, TLS or DTLS version" / "B<MaxProtocol> ... sets the
maximum ..." / "B<CipherString> Sets the ciphersuite list for (D)TLSv1.2 and
below" / "B<Ciphersuites> Sets the available ciphersuites for (D)TLSv1.3 ...
a colon-separated list" — and `doc/man5/config.pod`'s own worked example of
a named section (`[tls_system_default]`) setting `MinProtocol`. Real-world
deployments use varying section names (`[ssl_sect]`, `[system_default_sect]`,
a custom name) interchangeably, so this scans every INI section for the four
directives rather than hardcoding one name. INI-style — `configparser` is
sufficient, no new parsing library needed.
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
    """One `ProtocolConfig` per INI section that sets any of `MinProtocol`/
    `MaxProtocol`/`CipherString`/`Ciphersuites` (`configparser` lower-cases
    option names by default, matched against here case-insensitively for
    that reason). Never raises on malformed INI — an unparseable file
    yields an empty tuple; the caller's content-sniff already confirmed this
    file plausibly matched before this was even called."""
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
