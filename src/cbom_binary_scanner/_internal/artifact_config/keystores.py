"""PKCS12 (`.p12`/`.pfx`) and JKS (`.jks`) keystore parsing (M4 Stage 1) —
`cryptography.hazmat.primitives.serialization.pkcs12` for the former, `pyjks`
for the latter (both behind the `certs` optional extra, degrading the same
way `ingest/extract.py`'s `rpmfile`/`pycdlib` do).

**Never a hardcoded empty-password attempt against untrusted input.** Every
real `.p12`/`.jks` this project has generated or downloaded is
password-protected — a keystore is, definitionally, the thing a password
protects. This pipeline has no interactive password-prompt mechanism (it is
a static, unattended scanner), so the production call site
(`scanner.py`/`pipeline.py`) always calls these with `password=None` — which
is not "no attempt was made because the password was unknown", it is the
honest statement "we do not have a password to try", degrading to
`CoverageFlag.KEYSTORE_PASSWORD_REQUIRED` rather than guessing one. Tests
call these functions directly with a real, known password (the one used to
build the fixture) to prove the parsing logic itself is correct.

**Amended 2026-09-30: published defaults are tried, and success is a
finding.** Trying a vendor's *documented* default is not guessing a secret:
`changeit` is the JDK's published default store password (keytool
documentation; the password of the JDK's own `cacerts`), and PKCS #12 permits
an empty password, which many exporters write. A store that opens with one of
`DOCUMENTED_DEFAULT_PASSWORDS` is protected by a public value, which the
scanner reports as `CoverageFlag.KEYSTORE_DEFAULT_PASSWORD`. Nothing beyond
that list is ever attempted; any other store still ends in
`KEYSTORE_PASSWORD_REQUIRED`.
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
    """Returns every certificate and the private key (if present) from a
    PKCS12 archive. Empty (never raises) when `cryptography` is missing, no
    password was supplied, or the supplied password fails to open the
    archive."""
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
    """Returns every trusted certificate, private-key entry (with its own
    certificate chain), and secret-key entry from a JKS/JCEKS keystore.
    Empty (never raises) when `pyjks` is missing, no password was supplied,
    or the supplied password fails the store's own integrity check. A
    private/secret key entry that the store password alone couldn't decrypt
    (a per-entry password distinct from the store password) is skipped, not
    guessed at — `pyjks` itself reports this via `entry.is_decrypted()`."""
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
    """Best-effort key-size read from a JKS entry's decrypted PKCS8 private
    key bytes — `None` (never guessed) if `cryptography` is unavailable or
    the bytes don't parse as a recognized private key type."""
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
