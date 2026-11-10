"""Tests for `find_artifact_config` content sniffing across all M4 formats.

Uses the per-format fixtures, a negative control, and the coverage-flag fallbacks."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.artifact_config.scanner import find_artifact_config
from cbom_binary_scanner._internal.evidence import (
    CertificateMaterial,
    CoverageFlag,
    ProtocolConfig,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
)

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"


def test_pem_certificate_is_recognized() -> None:
    data = (_FIXTURES / "self_signed_cert.pem").read_bytes()
    result = find_artifact_config(data, "cert.pem")
    assert len(result.findings) == 1
    assert isinstance(result.findings[0], CertificateMaterial)
    assert result.coverage == ()


def test_pkcs12_without_password_flags_keystore_password_required() -> None:
    data = (_FIXTURES / "self_signed.p12").read_bytes()
    result = find_artifact_config(data, "test.p12")
    assert result.findings == ()
    assert CoverageFlag.KEYSTORE_PASSWORD_REQUIRED in result.coverage


def test_jks_without_password_flags_keystore_password_required() -> None:
    data = (_FIXTURES / "self_signed.jks").read_bytes()
    result = find_artifact_config(data, "test.jks")
    assert result.findings == ()
    assert CoverageFlag.KEYSTORE_PASSWORD_REQUIRED in result.coverage


def test_java_security_excerpt_is_recognized() -> None:
    data = (_FIXTURES / "java_security_excerpt.txt").read_bytes()
    result = find_artifact_config(data, "java.security")
    assert len(result.findings) == 2
    assert all(isinstance(f, ProtocolConfig) for f in result.findings)


def test_openssl_config_excerpt_is_recognized() -> None:
    data = (_FIXTURES / "openssl_ssl_sect_excerpt.cnf").read_bytes()
    result = find_artifact_config(data, "openssl.cnf")
    assert len(result.findings) == 1
    assert isinstance(result.findings[0], ProtocolConfig)


def test_android_netsec_fixture_is_recognized() -> None:
    data = (_FIXTURES / "network_security_config.xml").read_bytes()
    result = find_artifact_config(data, "network_security_config.xml")
    assert len(result.findings) > 0
    assert any(isinstance(f, RelatedCryptoMaterial) for f in result.findings)


def test_spring_security_bcrypt_fixture_is_recognized() -> None:
    data = (_FIXTURES / "spring_security_bcrypt.xml").read_bytes()
    result = find_artifact_config(data, "security.xml")
    assert len(result.findings) == 1
    assert isinstance(result.findings[0], SpecificAlgorithm)
    assert result.findings[0].name == "BCrypt"


def test_spring_boot_properties_fixture_is_recognized() -> None:
    data = (_FIXTURES / "application.properties").read_bytes()
    result = find_artifact_config(data, "application.properties")
    assert len(result.findings) == 1
    assert isinstance(result.findings[0], ProtocolConfig)


def test_spring_boot_yaml_fixture_is_recognized() -> None:
    data = (_FIXTURES / "application.yml").read_bytes()
    result = find_artifact_config(data, "application.yml")
    assert len(result.findings) == 1
    assert isinstance(result.findings[0], ProtocolConfig)


def test_negative_control_yields_nothing() -> None:
    data = (_FIXTURES / "not_a_config_file.txt").read_bytes()
    result = find_artifact_config(data, "not_a_config_file.txt")
    assert result.findings == ()
    assert result.coverage == ()


def test_empty_bytes_yield_nothing() -> None:
    result = find_artifact_config(b"", "empty.bin")
    assert result.findings == ()
    assert result.coverage == ()


def test_ordinary_binary_data_yields_nothing() -> None:
    result = find_artifact_config(bytes(range(256)) * 4, "data.bin")
    assert result.findings == ()
    assert result.coverage == ()


def test_malformed_cert_shaped_bytes_flag_cert_parse_failed() -> None:
    data = b"-----BEGIN CERTIFICATE-----\nnot a real certificate\n-----END CERTIFICATE-----\n"
    result = find_artifact_config(data, "broken.pem")
    assert result.findings == ()
    assert CoverageFlag.CERT_PARSE_FAILED in result.coverage


def test_config_shaped_name_with_no_match_flags_not_recognized() -> None:
    data = b"some.random.key=value\nanother.key=value2\n"
    result = find_artifact_config(data, "ssl-something.properties")
    assert result.findings == ()
    assert CoverageFlag.ARTIFACT_CONFIG_NOT_RECOGNIZED in result.coverage


def test_der_certificate_by_extension_hint_is_recognized() -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    pem_data = (_FIXTURES / "self_signed_cert.pem").read_bytes()
    cert = x509.load_pem_x509_certificate(pem_data)
    der_data = cert.public_bytes(Encoding.DER)

    result = find_artifact_config(der_data, "cert.der")
    assert len(result.findings) == 1
    assert isinstance(result.findings[0], CertificateMaterial)


def test_jceks_magic_is_recognized_the_same_as_jks() -> None:
    """A JCEKS file without a password is flagged like JKS, not ignored."""
    result = find_artifact_config(b"\xce\xce\xce\xce" + b"\x00" * 32, "keystore.jceks")
    assert result.findings == ()
    assert CoverageFlag.KEYSTORE_PASSWORD_REQUIRED in result.coverage


# Built for these tests (2026-09-30):
# - default_password.p12: `openssl req -x509 -key <rsa1024> -sha1` then
#   `openssl pkcs12 -export ... -passout pass:changeit` (OpenSSL 3, PBES2/AES-256)
# - default_password.jks: `keytool -genkeypair -keyalg RSA -keysize 2048
#   -storetype JKS -storepass changeit`
# - empty_password.p12: `openssl pkcs12 -export ... -passout pass:` (P-256 key)
@pytest.mark.parametrize(
    ("fixture", "key_algorithm", "key_size"),
    [
        ("default_password.p12", "RSA", 1024),
        ("default_password.jks", "RSA", 2048),
        ("empty_password.p12", "EC", 256),
    ],
)
def test_keystore_opened_by_a_documented_default_is_read_and_flagged(
    fixture: str, key_algorithm: str, key_size: int
) -> None:
    data = (_FIXTURES / fixture).read_bytes()
    result = find_artifact_config(data, fixture)
    assert CoverageFlag.KEYSTORE_DEFAULT_PASSWORD in result.coverage
    assert CoverageFlag.KEYSTORE_PASSWORD_REQUIRED not in result.coverage
    certs = [f for f in result.findings if isinstance(f, CertificateMaterial)]
    assert [(c.key_algorithm, c.key_size_bits) for c in certs] == [(key_algorithm, key_size)]


def test_a_pem_marker_inside_compiled_code_is_not_a_failed_certificate() -> None:
    # CPython's ssl.pyc holds PEM_HEADER as a marshalled string constant (yt-dlp bundle).
    data = b"\xe3\x00\x00\x00\xfa\x1b-----BEGIN CERTIFICATE-----\xfa\x19-----END CERTIFICATE-----"
    result = find_artifact_config(data, "ssl.pyc")
    assert CoverageFlag.CERT_PARSE_FAILED not in result.coverage
