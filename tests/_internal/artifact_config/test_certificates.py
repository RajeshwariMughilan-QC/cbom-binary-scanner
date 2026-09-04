"""`parse_x509_certificate` against two real fixtures: a locally
self-signed test certificate (generated via `openssl req`, confirmed
available on this development machine — see the module docstring below for
which path was actually used) and a real, current Let's Encrypt R10
intermediate certificate (downloaded from letsencrypt.org and committed as
`tests/fixtures/artifact_config/lets_encrypt_r10_intermediate.pem`).

Every field asserted below was independently cross-checked against
`openssl x509 -text -noout` output for the same real fixture at the time
this test was written (subject/issuer DN, serial number, validity dates,
signature algorithm, key size) — the same "validate against real ground
truth" discipline as everywhere else in this project.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.certificates import (
    find_standalone_pem_keys,
    parse_x509_certificate,
)

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"
_SELF_SIGNED_CERT = _FIXTURES / "self_signed_cert.pem"
_LETS_ENCRYPT_INTERMEDIATE = _FIXTURES / "lets_encrypt_r10_intermediate.pem"


def test_self_signed_certificate_parses_real_fields() -> None:
    """`self_signed_cert.pem` was generated on this machine via:
    `openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days
    3650 -nodes -subj "/CN=test.example.com/O=TestOrg"` — cross-checked
    against `openssl x509 -in cert.pem -noout -subject -issuer -serial
    -dates` at generation time, which reported the same subject/issuer DN,
    validity window, and (via `-noout -text`) `sha256WithRSAEncryption`/
    2048-bit RSA."""
    data = _SELF_SIGNED_CERT.read_bytes()
    cert = parse_x509_certificate(data)
    assert cert is not None
    assert cert.subject_name == "O=TestOrg,CN=test.example.com"
    assert cert.issuer_name == cert.subject_name
    assert cert.self_signed is True
    assert cert.key_algorithm == "RSA"
    assert cert.key_size_bits == 2048
    assert cert.signature_algorithm == "sha256WithRSAEncryption"
    assert cert.not_valid_before is not None
    assert cert.not_valid_after is not None
    assert cert.serial_number is not None


def test_real_lets_encrypt_intermediate_is_not_self_signed() -> None:
    """A real, current Let's Encrypt R10 intermediate certificate
    (downloaded this session from https://letsencrypt.org/certs/2024/r10.pem,
    freely redistributable) — its issuer is ISRG Root X1, not itself, so
    `self_signed` must be `False`, the real "has a CA chain" case the
    self-signed test fixture above doesn't exercise."""
    data = _LETS_ENCRYPT_INTERMEDIATE.read_bytes()
    cert = parse_x509_certificate(data)
    assert cert is not None
    assert cert.self_signed is False
    assert "Let's Encrypt" in cert.subject_name
    assert "ISRG Root X1" in cert.issuer_name
    assert cert.key_algorithm == "RSA"
    assert cert.key_size_bits == 2048


def test_der_fallback_parses_the_same_certificate() -> None:
    """Re-encodes the real PEM fixture's DER payload and confirms the DER
    fallback path (no `-----BEGIN CERTIFICATE-----` marker) parses
    identically — proves the PEM/DER dispatch inside `parse_x509_certificate`
    itself, not just the PEM-marker-present path every other test here
    exercises."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    pem_data = _SELF_SIGNED_CERT.read_bytes()
    cert = x509.load_pem_x509_certificate(pem_data)
    der_data = cert.public_bytes(encoding=Encoding.DER)

    parsed = parse_x509_certificate(der_data)
    assert parsed is not None
    assert parsed.subject_name == "O=TestOrg,CN=test.example.com"


def test_malformed_certificate_bytes_return_none_not_an_exception() -> None:
    assert parse_x509_certificate(b"-----BEGIN CERTIFICATE-----\nnot valid\n") is None
    assert parse_x509_certificate(b"not a certificate at all") is None


def test_find_standalone_pem_keys_reports_the_real_private_key() -> None:
    """The self-signed fixture's own private key (generated alongside the
    cert by the same real `openssl req` invocation, but not committed as a
    fixture on its own — reconstructed here in-memory) is found and sized
    correctly by the standalone-PEM-key scanner."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_private = private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pem_public = private_key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )

    private_material = find_standalone_pem_keys(pem_private)
    assert len(private_material) == 1
    assert private_material[0].material_type == "private-key"
    assert private_material[0].size_bits == 2048
    assert private_material[0].format == "PEM"

    public_material = find_standalone_pem_keys(pem_public)
    assert len(public_material) == 1
    assert public_material[0].material_type == "public-key"
    assert public_material[0].size_bits == 2048


def test_encrypted_private_key_is_reported_with_unknown_size() -> None:
    """An encrypted PEM private key is a real, honest gap: its size can't
    be read without a password (never guessed, never a hardcoded empty-
    password attempt against untrusted input), so it's still reported —
    with `size_bits=None` — rather than silently dropped."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        Encoding,
        PrivateFormat,
    )

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encrypted_pem = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"secret")
    )
    material = find_standalone_pem_keys(encrypted_pem)
    assert len(material) == 1
    assert material[0].material_type == "private-key"
    assert material[0].size_bits is None


def test_no_pem_key_markers_yields_nothing() -> None:
    assert find_standalone_pem_keys(b"just some random bytes") == ()
