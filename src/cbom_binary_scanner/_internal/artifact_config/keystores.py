"""PKCS12 (`.p12`/`.pfx`) and JKS keystore parsing (M4 Stage 1).

Uses `cryptography` and `pyjks` from the optional `certs` extra.

Passwords: the scanner has no password. It tries only published defaults
(`DOCUMENTED_DEFAULT_PASSWORDS`: empty, and the JDK's `changeit`).
- Opens with a default: reported as `KEYSTORE_DEFAULT_PASSWORD`.
- Otherwise: `KEYSTORE_PASSWORD_REQUIRED`.
Tests pass the fixture's real password to check parsing.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Callable

from cbom_binary_scanner._internal.artifact_config.certificates import (
    _certificate_from,
    cryptography_available,
    parse_x509_certificate,
)
from cbom_binary_scanner._internal.artifact_config.certificates import (
    _key_algorithm_and_size as _cert_key_algorithm_and_size,
)
from cbom_binary_scanner._internal.evidence import CertificateMaterial, RelatedCryptoMaterial

_KeystoreItem = CertificateMaterial | RelatedCryptoMaterial

# Published defaults only (see the module docstring's amendment).
DOCUMENTED_DEFAULT_PASSWORDS: tuple[str, ...] = (
    "changeit",  # the JDK's documented default, tried in order to report it
    "",  # PKCS #12 permits an empty password
)


def open_with_documented_default(
    parse: Callable[[bytes, str | None], tuple[_KeystoreItem, ...]], data: bytes
) -> tuple[_KeystoreItem, ...]:
    """The store's contents if one documented default opens it, else ()."""
    for password in DOCUMENTED_DEFAULT_PASSWORDS:
        items = parse(data, password)
        if items:
            return items
    return ()


def pyjks_available() -> bool:
    return importlib.util.find_spec("jks") is not None


def parse_pkcs12(data: bytes, password: str | None = None) -> tuple[_KeystoreItem, ...]:
    """Certificates and private key from a PKCS12 archive.

    Empty if `cryptography` is missing, no password is given, or the password is wrong."""
    if not cryptography_available() or password is None:
        return ()

    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import pkcs12

    try:
        loaded = pkcs12.load_key_and_certificates(data, password.encode("utf-8"))
    except (ValueError, UnsupportedAlgorithm, TypeError):
        if password:
            return ()
        # An "empty" password is written either as a zero-length password or
        # as none at all, depending on the exporting tool.
        try:
            loaded = pkcs12.load_key_and_certificates(data, None)
        except (ValueError, UnsupportedAlgorithm, TypeError):
            return ()

    key, cert, additional_certs = loaded
    results: list[_KeystoreItem] = []

    if cert is not None:
        results.append(_certificate_from(cert))
    for additional in additional_certs or ():
        results.append(_certificate_from(additional))
    if key is not None:
        _, key_size_bits = _cert_key_algorithm_and_size(key.public_key())
        results.append(
            RelatedCryptoMaterial(
                material_type="private-key", size_bits=key_size_bits, format="PKCS12"
            )
        )

    return tuple(results)


def parse_jks(data: bytes, password: str | None = None) -> tuple[_KeystoreItem, ...]:
    """Trusted certificates, private keys (with chains) and secret keys from a JKS/JCEKS store.

    Empty if `pyjks` is missing, no password is given, or the password is wrong.
    Entries with their own separate password are skipped."""
    if not pyjks_available() or password is None:
        return ()

    import jks

    try:
        store = jks.KeyStore.loads(data, password)
    except jks.util.KeystoreException:
        return ()

    results: list[_KeystoreItem] = []

    for cert_entry in store.certs.values():
        material = parse_x509_certificate(cert_entry.cert)
        if material is not None:
            results.append(material)

    for key_entry in store.private_keys.values():
        if not key_entry.is_decrypted():
            continue
        results.append(
            RelatedCryptoMaterial(
                material_type="private-key",
                size_bits=_jks_private_key_size(key_entry.pkey_pkcs8),
                format="JKS",
            )
        )
        for _cert_type, cert_der in key_entry.cert_chain:
            material = parse_x509_certificate(cert_der)
            if material is not None:
                results.append(material)

    for secret_entry in store.secret_keys.values():
        if not secret_entry.is_decrypted():
            continue
        results.append(
            RelatedCryptoMaterial(material_type="secret-key", size_bits=None, format="JKS")
        )

    return tuple(results)


def _jks_private_key_size(pkey_pkcs8_der: bytes) -> int | None:
    """Key size of a decrypted PKCS8 key from a JKS entry, or `None`."""
    if not cryptography_available():
        return None
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_der_private_key

    try:
        private_key = load_der_private_key(pkey_pkcs8_der, password=None)
    except (ValueError, UnsupportedAlgorithm, TypeError):
        return None
    _, size_bits = _cert_key_algorithm_and_size(private_key.public_key())
    return size_bits
