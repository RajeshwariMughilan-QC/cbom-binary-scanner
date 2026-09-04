"""`parse_pkcs12`/`parse_jks` against real fixtures — both built with real,
locally available tools on this development machine (confirmed available
before falling back to any other strategy, per this project's own fixture
discipline):

- `self_signed.p12` was built via `openssl pkcs12 -export -inkey key.pem
  -in cert.pem -out test.p12 -passout pass:testpass123` (a real `.p12`,
  password `testpass123`).
- `self_signed.jks` was built via `keytool -genkeypair -alias testkey
  -keyalg RSA -keysize 2048 -validity 3650 -keystore test.jks -storepass
  changeit123 -keypass changeit123 -dname "CN=jks.example.com, O=TestOrg"
  -storetype JKS` (Eclipse Adoptium/Temurin JDK 17's own `keytool`, a real
  JKS keystore, password `changeit123`).

Every field asserted below was cross-checked at fixture-generation time
against `openssl pkcs12 -info`/`keytool -list -v` output for the same real
fixture."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.keystores import parse_jks, parse_pkcs12
from cbom_binary_scanner._internal.evidence import CertificateMaterial, RelatedCryptoMaterial

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config"
_P12 = _FIXTURES / "self_signed.p12"
_JKS = _FIXTURES / "self_signed.jks"
_P12_PASSWORD = "testpass123"
_JKS_PASSWORD = "changeit123"


def test_pkcs12_with_real_password_yields_cert_and_key() -> None:
    data = _P12.read_bytes()
    results = parse_pkcs12(data, _P12_PASSWORD)
    assert len(results) == 2

    certs = [r for r in results if isinstance(r, CertificateMaterial)]
    keys = [r for r in results if isinstance(r, RelatedCryptoMaterial)]
    assert len(certs) == 1
    assert len(keys) == 1
    assert certs[0].subject_name == "O=TestOrg,CN=test.example.com"
    assert certs[0].key_size_bits == 2048
    assert keys[0].material_type == "private-key"
    assert keys[0].size_bits == 2048
    assert keys[0].format == "PKCS12"


def test_pkcs12_with_no_password_yields_nothing() -> None:
    """No password supplied — never a hardcoded empty-password attempt
    against untrusted input; the caller (scanner.py) attaches
    `CoverageFlag.KEYSTORE_PASSWORD_REQUIRED` for this exact case."""
    assert parse_pkcs12(_P12.read_bytes()) == ()


def test_pkcs12_with_wrong_password_yields_nothing_not_an_exception() -> None:
    assert parse_pkcs12(_P12.read_bytes(), "definitely-wrong") == ()


def test_pkcs12_malformed_bytes_yield_nothing() -> None:
    assert parse_pkcs12(b"not a pkcs12 file", "anything") == ()


def test_jks_with_real_password_yields_cert_and_key() -> None:
    data = _JKS.read_bytes()
    results = parse_jks(data, _JKS_PASSWORD)
    assert len(results) == 2

    certs = [r for r in results if isinstance(r, CertificateMaterial)]
    keys = [r for r in results if isinstance(r, RelatedCryptoMaterial)]
    assert len(certs) == 1
    assert len(keys) == 1
    assert certs[0].subject_name == "CN=jks.example.com,O=TestOrg"
    assert certs[0].self_signed is True
    assert keys[0].material_type == "private-key"
    assert keys[0].size_bits == 2048
    assert keys[0].format == "JKS"


def test_jks_with_no_password_yields_nothing() -> None:
    assert parse_jks(_JKS.read_bytes()) == ()


def test_jks_with_wrong_password_yields_nothing_not_an_exception() -> None:
    assert parse_jks(_JKS.read_bytes(), "definitely-wrong") == ()


def test_jks_malformed_bytes_yield_nothing() -> None:
    assert parse_jks(b"not a jks file at all", "anything") == ()
