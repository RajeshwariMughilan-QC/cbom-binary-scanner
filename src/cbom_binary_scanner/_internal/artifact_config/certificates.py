"""X.509 certificate parsing (M4 Stage 1) via the `cryptography` library
(the `certs` optional extra) — the same "optional dependency + `CoverageFlag`
degrade" pattern `ingest/extract.py` already uses for `rpmfile`/`pycdlib`/
`zstandard` (`importlib.util.find_spec`, checked at the call site, never at
import time — the real `import cryptography...` statements below only ever
execute once that check has passed).

Never raises on malformed input: a real cert-shaped blob that fails to parse
degrades to `None` (the caller attaches `CoverageFlag.CERT_PARSE_FAILED`),
the same "recognized, not yet analyzable" honesty pattern
`MANAGED_CLASS_PARSE_FAILED` already established.
"""

from __future__ import annotations

import contextlib
import importlib.util
from typing import TYPE_CHECKING

from cbom_binary_scanner._internal.evidence import CertificateMaterial, RelatedCryptoMaterial

if TYPE_CHECKING:
    # Only for static type-checking — `cryptography` may genuinely be absent
    # at runtime (it's an optional dependency), but mypy needs a real type
    # here rather than `object` soup with `getattr`/`# type: ignore` scattered
    # through every access below.
    from cryptography import x509

PEM_CERTIFICATE_MARKER = b"-----BEGIN CERTIFICATE-----"


def cryptography_available() -> bool:
    return importlib.util.find_spec("cryptography") is not None


def _key_algorithm_and_size(public_key: object) -> tuple[str | None, int | None]:
    """Never guesses — only the key types `cryptography` itself exposes a
    concrete Python type for are named; anything else (a key type this
    project hasn't seen yet) leaves both fields `None` rather than a wrong
    guess."""
    from cryptography.hazmat.primitives.asymmetric import (
        dsa,
        ec,
        ed448,
        ed25519,
        rsa,
    )

    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.key_size
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 456
    return None, None


def _not_valid_before(cert: x509.Certificate) -> str:
    # cryptography >=42 deprecated the naive `not_valid_before` in favor of
    # the tz-aware `not_valid_before_utc` — prefer the new attribute, fall
    # back for older installed versions (both exist as real attributes on
    # every currently-supported cryptography release this project targets;
    # `getattr` with a default only guards the *version* difference, not a
    # missing attribute altogether).
    value = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    return str(value.isoformat())


def _not_valid_after(cert: x509.Certificate) -> str:
    value = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return str(value.isoformat())


def _signature_algorithm(cert: x509.Certificate) -> str | None:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None)
    if isinstance(name, str) and name:
        return name
    return str(oid.dotted_string)


def _certificate_from(cert: x509.Certificate) -> CertificateMaterial:
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    key_algorithm, key_size_bits = _key_algorithm_and_size(cert.public_key())

    return CertificateMaterial(
        subject_name=subject,
        issuer_name=issuer,
        serial_number=str(cert.serial_number),
        not_valid_before=_not_valid_before(cert),
        not_valid_after=_not_valid_after(cert),
        signature_algorithm=_signature_algorithm(cert),
        key_algorithm=key_algorithm,
        key_size_bits=key_size_bits,
        # A plain subject==issuer text match — the honest, cheap check this
        # project's own scope (see ADR 0008) commits to: reports what the
        # certificate *says* about itself, never a full chain-validation
        # signature check (out of scope, per the plan's own "does not
        # re-implement a trust-chain validator").
        self_signed=subject == issuer,
    )


def parse_x509_certificate(data: bytes) -> CertificateMaterial | None:
    """Tries PEM first (via the real `-----BEGIN CERTIFICATE-----` marker),
    falls back to DER. Returns `None` — never raises — on a missing
    dependency or a parse failure; the caller attaches the matching
    `CoverageFlag` (`CRYPTO_LIB_MISSING` / `CERT_PARSE_FAILED`)."""
    if not cryptography_available():
        return None

    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        if PEM_CERTIFICATE_MARKER in data:
            cert = x509.load_pem_x509_certificate(data)
        else:
            cert = x509.load_der_x509_certificate(data)
        return _certificate_from(cert)
    except (ValueError, UnsupportedAlgorithm, TypeError, AttributeError):
        return None


# Real PEM headers (RFC 7468 / PKCS#1 / PKCS#8) — literal-marker matching,
# the same mechanism `native/api_markers.py` already uses for symbol/string
# markers (no new scanning technique). An encrypted private key's contents
# can't be sized without its password (never guessed, never a hardcoded
# empty-password attempt against untrusted input), so it's still reported —
# honestly, with `size_bits=None` — rather than silently skipped.
_PEM_PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN DSA PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
)
_PEM_ENCRYPTED_PRIVATE_KEY_MARKER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
_PEM_PUBLIC_KEY_MARKER = b"-----BEGIN PUBLIC KEY-----"


def _standalone_private_key_material(data: bytes) -> RelatedCryptoMaterial:
    size_bits: int | None = None
    if _PEM_ENCRYPTED_PRIVATE_KEY_MARKER not in data:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        try:
            private_key = load_pem_private_key(data, password=None)
            _, size_bits = _key_algorithm_and_size(private_key.public_key())
        except (ValueError, UnsupportedAlgorithm, TypeError):
            size_bits = None
    return RelatedCryptoMaterial(material_type="private-key", size_bits=size_bits, format="PEM")


def _standalone_public_key_material(data: bytes) -> RelatedCryptoMaterial:
    size_bits: int | None = None
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    try:
        public_key = load_pem_public_key(data)
        _, size_bits = _key_algorithm_and_size(public_key)
    except (ValueError, UnsupportedAlgorithm, TypeError):
        size_bits = None
    return RelatedCryptoMaterial(material_type="public-key", size_bits=size_bits, format="PEM")


def find_standalone_pem_keys(data: bytes) -> tuple[RelatedCryptoMaterial, ...]:
    """A `-----BEGIN ... KEY-----` block found standalone (not inside a
    keystore) — literal-marker matching, mirroring
    `native/api_markers.find_api_markers`'s own approach. Empty when
    `cryptography` is unavailable."""
    if not cryptography_available():
        return ()

    results: list[RelatedCryptoMaterial] = []
    if any(marker in data for marker in _PEM_PRIVATE_KEY_MARKERS):
        results.append(_standalone_private_key_material(data))
    if _PEM_PUBLIC_KEY_MARKER in data:
        results.append(_standalone_public_key_material(data))
    return tuple(results)


def parse_der_key(data: bytes) -> RelatedCryptoMaterial | None:
    """A bare DER key (PKCS #8 / traditional private key, or SubjectPublicKeyInfo)
    in a `.der`/`.cer`/`.crt` file that is not a certificate. `None` when it
    is neither, or when `cryptography` is unavailable."""
    if not cryptography_available():
        return None
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import (
        load_der_private_key,
        load_der_public_key,
    )

    try:
        private_key = load_der_private_key(data, password=None)
    except (ValueError, UnsupportedAlgorithm, TypeError):
        pass
    else:
        _, size_bits = _key_algorithm_and_size(private_key.public_key())
        return RelatedCryptoMaterial(material_type="private-key", size_bits=size_bits, format="DER")
    try:
        public_key = load_der_public_key(data)
    except (ValueError, UnsupportedAlgorithm, TypeError):
        return None
    _, size_bits = _key_algorithm_and_size(public_key)
    return RelatedCryptoMaterial(material_type="public-key", size_bits=size_bits, format="DER")


def pem_key_algorithms(data: bytes) -> tuple[str, ...]:
    """The algorithm of each unencrypted standalone PEM key (dossier 0014): RSA, DSA,
    Ed25519/Ed448, or an EC key's named curve -- never a guess for anything else."""
    if not cryptography_available():
        return ()
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key,
        load_pem_public_key,
    )

    keys: list[object] = []
    if (
        any(marker in data for marker in _PEM_PRIVATE_KEY_MARKERS)
        and _PEM_ENCRYPTED_PRIVATE_KEY_MARKER not in data
    ):
        with contextlib.suppress(ValueError, UnsupportedAlgorithm, TypeError):
            keys.append(load_pem_private_key(data, password=None).public_key())
    if _PEM_PUBLIC_KEY_MARKER in data:
        with contextlib.suppress(ValueError, UnsupportedAlgorithm, TypeError):
            keys.append(load_pem_public_key(data))
    names: list[str] = []
    for key in keys:
        if isinstance(key, ec.EllipticCurvePublicKey):
            names.append(key.curve.name)
            continue
        algorithm, _size = _key_algorithm_and_size(key)
        if algorithm is not None and algorithm != "EC":
            names.append(algorithm)
    return tuple(dict.fromkeys(names))
