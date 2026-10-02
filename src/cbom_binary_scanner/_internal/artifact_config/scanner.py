"""M4's content-sniffing dispatcher — mirrors `composition/scanner.py`'s
role as the one place that decides which parser (if any) applies, from real
content markers rather than trusting a filename extension alone (untrusted
input, same discipline as every other format sniff in this project).
Extension is used only as a weak, last-resort hint when content-sniffing
itself is inconclusive (an ambiguous plain-text file).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.android_netsec import (
    parse_network_security_config,
)
from cbom_binary_scanner._internal.artifact_config.certificates import (
    PEM_CERTIFICATE_MARKER,
    cryptography_available,
    find_standalone_pem_keys,
    parse_x509_certificate,
)
from cbom_binary_scanner._internal.artifact_config.java_security import (
    parse_java_security_policy,
)
from cbom_binary_scanner._internal.artifact_config.keystores import (
    open_with_documented_default,
    parse_jks,
    parse_pkcs12,
    pyjks_available,
)
from cbom_binary_scanner._internal.artifact_config.openssl_config import parse_openssl_config
from cbom_binary_scanner._internal.artifact_config.spring_config import (
    parse_spring_boot_ssl_properties,
    parse_spring_security_xml,
    yaml_available,
)
from cbom_binary_scanner._internal.evidence import (
    CertificateMaterial,
    CoverageFlag,
    ProtocolConfig,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
)

ArtifactConfigFinding = (
    CertificateMaterial | RelatedCryptoMaterial | ProtocolConfig | SpecificAlgorithm
)


@dataclass(frozen=True)
class ArtifactConfigResult:
    findings: tuple[ArtifactConfigFinding, ...]
    coverage: tuple[CoverageFlag, ...]
    # Which sub-parser produced `findings` — `None` when `findings` is empty.
    # Consumed by `pipeline.py` for a source-specific `detection_method`, and
    # (for `"java_security"` specifically) by `correlator/contradict.py`'s
    # rule 3: only a `java.security` disabled-algorithms directive is a real
    # "this is disabled" fact, as distinct from every other `ProtocolConfig`
    # source here (Android netsec, OpenSSL config, Spring Boot), which
    # reports a *selected*/observed configuration, not a policy prohibition.
    source: str | None = None


_JKS_MAGIC = b"\xfe\xed\xfe\xed"
_JCEKS_MAGIC = b"\xce\xce\xce\xce"
# A real DER PKCS12 file is a SEQUENCE (`0x30`) whose content includes the
# real `pkcs-12` / `pkcs-7` bag OIDs — `1.2.840.113549.1.12` — encoded as raw
# BER/DER OID bytes (06 06/07/08/09/0a 2A 86 48 86 F7 0D 01 0C, the DER
# encoding of that arc). Checked as a literal byte substring, the same
# "marker matching" discipline as everywhere else in this project, rather
# than a full ASN.1 parse just to decide whether to *attempt* one.
_PKCS12_OID_MARKER = bytes.fromhex("2a864886f70d010c")
_DER_SEQUENCE_TAG = 0x30

_JAVA_SECURITY_MARKERS = (b"jdk.tls.disabledAlgorithms", b"jdk.certpath.disabledAlgorithms")
_OPENSSL_CONFIG_MARKERS = (b"MinProtocol", b"MaxProtocol", b"CipherString", b"Ciphersuites")
_NETSEC_ROOT_MARKER = b"<network-security-config"
_SPRING_BEANS_ROOT_MARKER = b"<beans"
_SPRING_CRYPTO_CLASS_MARKER = b"org.springframework.security.crypto."
_SPRING_BOOT_SSL_MARKER = b"server.ssl."

_TEXT_SNIFF_MAX_BYTES = 1024
_CONTENT_LOOKUP_MAX_BYTES = 65536  # bounded — never scan an entire multi-GB file for a text marker

_CONFIG_LIKE_NAME_HINTS = (
    "security",
    "ssl",
    "netsec",
    "network_security_config",
    ".cnf",
    ".conf",
    ".ini",
)


def _looks_like_text(window: bytes) -> bool:
    if b"\x00" in window:
        return False
    try:
        window.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _der_pkcs12_like(data: bytes) -> bool:
    return len(data) > 0 and data[0] == _DER_SEQUENCE_TAG and _PKCS12_OID_MARKER in data[:4096]


def _parse_certificate_and_key_findings(
    data: bytes,
) -> tuple[list[ArtifactConfigFinding], list[CoverageFlag]]:
    findings: list[ArtifactConfigFinding] = []
    coverage: list[CoverageFlag] = []

    certificate = parse_x509_certificate(data)
    if certificate is not None:
        findings.append(certificate)
    elif not cryptography_available():
        coverage.append(CoverageFlag.CRYPTO_LIB_MISSING)
    else:
        coverage.append(CoverageFlag.CERT_PARSE_FAILED)

    findings.extend(find_standalone_pem_keys(data))
    return findings, coverage


def _spring_is_yaml(filename: str, data: bytes) -> bool:
    lower = filename.lower()
    if lower.endswith((".yml", ".yaml")):
        return True
    if lower.endswith(".properties"):
        return False
    # Extension-less/ambiguous: a flat `server.ssl.protocol=...` key is the
    # real `.properties` shape; YAML's own nested-mapping shape never
    # contains a literal dotted `server.ssl.` key text.
    return _SPRING_BOOT_SSL_MARKER not in data


def find_artifact_config(data: bytes, filename: str) -> ArtifactConfigResult:
    """Content-sniffs `data` against every M4 format, in order from most to
    least structurally specific, and returns whichever single format's
    parser produced results (or an honest "recognized but not parsed"
    coverage flag). Never trusts `filename` as the primary signal — it is
    consulted only to disambiguate `.properties` vs `.yml` for Spring Boot's
    identically-worded `server.ssl.*` keys, and as a last-resort hint for
    whether an unmatched plain-text file was plausibly config-shaped at all.
    """
    if not data:
        return ArtifactConfigResult(findings=(), coverage=())

    # --- Stage 1: certificates, keystores, standalone keys (binary/PEM) ---

    if PEM_CERTIFICATE_MARKER in data or any(
        marker in data
        for marker in (
            b"-----BEGIN PRIVATE KEY-----",
            b"-----BEGIN RSA PRIVATE KEY-----",
            b"-----BEGIN EC PRIVATE KEY-----",
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
            b"-----BEGIN PUBLIC KEY-----",
        )
    ):
        findings, coverage = _parse_certificate_and_key_findings(data)
        return ArtifactConfigResult(
            findings=tuple(findings), coverage=tuple(coverage), source="certificate_or_key"
        )

    if data.startswith(_JKS_MAGIC) or data.startswith(_JCEKS_MAGIC):
        if not pyjks_available():
            return ArtifactConfigResult(findings=(), coverage=(CoverageFlag.CRYPTO_LIB_MISSING,))
        results = open_with_documented_default(parse_jks, data)
        if results:
            return ArtifactConfigResult(
                findings=results,
                coverage=(CoverageFlag.KEYSTORE_DEFAULT_PASSWORD,),
                source="jks",
            )
        return ArtifactConfigResult(
            findings=(), coverage=(CoverageFlag.KEYSTORE_PASSWORD_REQUIRED,)
        )

    if _der_pkcs12_like(data):
        if not cryptography_available():
            return ArtifactConfigResult(findings=(), coverage=(CoverageFlag.CRYPTO_LIB_MISSING,))
        results = open_with_documented_default(parse_pkcs12, data)
        if results:
            return ArtifactConfigResult(
                findings=results,
                coverage=(CoverageFlag.KEYSTORE_DEFAULT_PASSWORD,),
                source="pkcs12",
            )
        return ArtifactConfigResult(
            findings=(), coverage=(CoverageFlag.KEYSTORE_PASSWORD_REQUIRED,)
        )

    # A bare DER certificate (no PEM marker, not a keystore) — extension is a
    # legitimate weak hint here, since DER's own `SEQUENCE` tag is otherwise
    # indistinguishable from countless other DER-encoded structures.
    lower_name = filename.lower()
    if lower_name.endswith((".der", ".cer", ".crt")) and data[0:1] == bytes((_DER_SEQUENCE_TAG,)):
        certificate = parse_x509_certificate(data)
        if certificate is not None:
            return ArtifactConfigResult(
                findings=(certificate,), coverage=(), source="certificate_or_key"
            )
        flag = (
            CoverageFlag.CRYPTO_LIB_MISSING
            if not cryptography_available()
            else CoverageFlag.CERT_PARSE_FAILED
        )
        return ArtifactConfigResult(findings=(), coverage=(flag,))

    # --- Stage 2/3: text-based config formats ---

    window = data[:_CONTENT_LOOKUP_MAX_BYTES]
    if not _looks_like_text(window[:_TEXT_SNIFF_MAX_BYTES]):
        return ArtifactConfigResult(findings=(), coverage=())

    text = window.decode("utf-8", errors="replace")

    if any(marker in window for marker in _JAVA_SECURITY_MARKERS):
        java_findings = parse_java_security_policy(text)
        if java_findings:
            return ArtifactConfigResult(findings=java_findings, coverage=(), source="java_security")

    if any(marker in window for marker in _OPENSSL_CONFIG_MARKERS):
        openssl_findings = parse_openssl_config(text)
        if openssl_findings:
            return ArtifactConfigResult(
                findings=openssl_findings, coverage=(), source="openssl_config"
            )

    if _NETSEC_ROOT_MARKER in window:
        netsec_findings = parse_network_security_config(text)
        if netsec_findings:
            return ArtifactConfigResult(
                findings=netsec_findings, coverage=(), source="android_netsec"
            )
        return ArtifactConfigResult(findings=(), coverage=())

    if _SPRING_BEANS_ROOT_MARKER in window and _SPRING_CRYPTO_CLASS_MARKER in window:
        spring_xml_findings = parse_spring_security_xml(text)
        if spring_xml_findings:
            return ArtifactConfigResult(
                findings=spring_xml_findings, coverage=(), source="spring_security_xml"
            )

    if _SPRING_BOOT_SSL_MARKER in window or (
        re.search(rb"^\s*ssl:\s*$", window, re.MULTILINE) and b"server:" in window
    ):
        is_yaml = _spring_is_yaml(filename, window)
        if is_yaml and not yaml_available():
            return ArtifactConfigResult(findings=(), coverage=(CoverageFlag.YAML_LIB_MISSING,))
        spring_boot_findings = parse_spring_boot_ssl_properties(text, is_yaml=is_yaml)
        if spring_boot_findings:
            source = "spring_boot_yaml" if is_yaml else "spring_boot_properties"
            return ArtifactConfigResult(findings=spring_boot_findings, coverage=(), source=source)

    if any(hint in lower_name for hint in _CONFIG_LIKE_NAME_HINTS) or Path(filename).suffix in (
        ".properties",
        ".yml",
        ".yaml",
        ".xml",
    ):
        return ArtifactConfigResult(
            findings=(), coverage=(CoverageFlag.ARTIFACT_CONFIG_NOT_RECOGNIZED,)
        )

    return ArtifactConfigResult(findings=(), coverage=())
