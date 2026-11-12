"""Code-signing certificates and DER compiled into binaries (dossier 0032).

The inputs are built here from keys and certificates `cryptography` generates: a fake ELF with
a DER certificate and keys compiled in, a minimal PE whose certificate table holds a PKCS#7
signature, an APK with a signing block, a JAR signature member.
"""

from __future__ import annotations

import datetime
import os
import struct

import pytest

pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from cbom_binary_scanner._internal.artifact_config.der_scan import find_der_material
from cbom_binary_scanner._internal.artifact_config.scanner import find_artifact_config
from cbom_binary_scanner._internal.artifact_config.signatures import (
    apk_signing_block_range,
    is_jar_signature,
    pe_signature_range,
)
from cbom_binary_scanner._internal.evidence import CertificateMaterial, RelatedCryptoMaterial


def _certificate(
    name: str, key: object, eku: x509.ObjectIdentifier | None = None
) -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return builder.sign(key, hashes.SHA256())  # type: ignore[arg-type]


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def signer(rsa_key: rsa.RSAPrivateKey) -> x509.Certificate:
    return _certificate("Test Code Signer", rsa_key, ExtendedKeyUsageOID.CODE_SIGNING)


@pytest.fixture(scope="module")
def pkcs7_der(signer: x509.Certificate, rsa_key: rsa.RSAPrivateKey) -> bytes:
    tsa_key = ec.generate_private_key(ec.SECP256R1())
    tsa = _certificate("Test Time Stamping", tsa_key, ExtendedKeyUsageOID.TIME_STAMPING)
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"authenticode content")
        .add_signer(signer, rsa_key, hashes.SHA256())
        .add_certificate(tsa)
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )


def _pe(signature: bytes) -> bytes:
    """A minimal PE32+ whose data directory 4 points at a WIN_CERTIFICATE after the headers."""
    head = bytearray(0x200)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    head[0x80:0x84] = b"PE\0\0"
    optional = 0x80 + 24
    struct.pack_into("<H", head, optional, 0x20B)
    entry = struct.pack("<IHH", 8 + len(signature), 0x0200, 2) + signature
    struct.pack_into("<II", head, optional + 112 + 4 * 8, len(head), len(entry))
    return bytes(head) + entry


def _subjects(findings: object) -> dict[str, str | None]:
    return {f.subject_name: f.purpose for f in findings if isinstance(f, CertificateMaterial)}  # type: ignore[attr-defined]


def test_pe_signature_certificates_with_their_purpose(pkcs7_der: bytes) -> None:
    data = _pe(pkcs7_der)
    assert pe_signature_range(data) == (0x200, len(data))
    result = find_artifact_config(data, "app.exe")
    assert _subjects(result.findings) == {
        "CN=Test Code Signer": "code-signing",
        "CN=Test Time Stamping": "timestamping",
    }
    signer = next(f for f in result.findings if isinstance(f, CertificateMaterial))
    assert signer.key_algorithm in ("RSA", "EC")


def test_an_unsigned_pe_has_no_signature_range() -> None:
    data = bytearray(_pe(b""))
    struct.pack_into("<II", data, 0x80 + 24 + 112 + 32, 0, 0)
    assert pe_signature_range(bytes(data)) is None


def test_der_compiled_into_an_executable(signer: x509.Certificate) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    private_der = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public_der = (
        rsa.generate_private_key(65537, 3072)
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    body = (
        b"\x7fELF"
        + os.urandom(3000)
        + signer.public_bytes(serialization.Encoding.DER)
        + os.urandom(500)
        + private_der
        + b"\0" * 64
        + public_der
        + os.urandom(200)
    )
    result = find_artifact_config(body, "program")
    assert _subjects(result.findings) == {"CN=Test Code Signer": "embedded"}
    keys = sorted(
        (f.material_type, f.size_bits)
        for f in result.findings
        if isinstance(f, RelatedCryptoMaterial)
    )
    assert keys == [("private-key", 384), ("public-key", 3072)]


def test_random_bytes_and_lookalikes_give_nothing() -> None:
    noise = b"\x7fELF" + os.urandom(200_000)
    lookalike = b"\x30\x82\x01\x00\x30\x82\x00\xf0\xa0\x03\x02\x01\x02" + os.urandom(300)
    assert find_der_material(noise + lookalike).findings == ()
    assert find_artifact_config(noise, "program").findings == ()


def test_apk_signing_block(signer: x509.Certificate) -> None:
    cert = signer.public_bytes(serialization.Encoding.DER)
    pair = struct.pack("<QI", 4 + len(cert) + 8, 0x7109871A) + struct.pack("<I", len(cert)) + cert
    size = len(pair) + 8 + 16
    block = struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"
    entries = b"PK\x03\x04" + b"\0" * 26
    central = len(entries) + len(block)
    eocd = b"PK\x05\x06" + b"\0" * 12 + struct.pack("<I", central) + b"\0\0"
    data = entries + block + b"PK\x01\x02" + b"\0" * 42 + eocd
    assert apk_signing_block_range(data) == (len(entries), central)
    assert _subjects(find_artifact_config(data, "app.apk").findings) == {
        "CN=Test Code Signer": "code-signing"
    }


def test_jar_signature_member(pkcs7_der: bytes) -> None:
    assert is_jar_signature("META-INF/CERT.RSA") and is_jar_signature("a.jar!/META-INF/X.EC")
    assert not is_jar_signature("META-INF/MANIFEST.MF")
    found = _subjects(find_artifact_config(pkcs7_der, "META-INF/ANDROIDD.RSA").findings)
    assert found["CN=Test Code Signer"] == "code-signing"


def test_sec1_and_pkcs1_private_keys_as_openssl_writes_them() -> None:
    """`openssl genpkey -algorithm EC -outform DER` writes SEC1 (version 1), not PKCS#8."""
    sec1 = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    pkcs1 = rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    body = b"\x7fELF" + os.urandom(100) + sec1 + os.urandom(100) + pkcs1 + os.urandom(100)
    keys = sorted(
        (f.material_type, f.size_bits)
        for f in find_artifact_config(body, "program").findings
        if isinstance(f, RelatedCryptoMaterial)
    )
    assert keys == [("private-key", 384), ("private-key", 2048)]
