"""M4 dispatcher: choose the parser for a file by its content.

The filename extension is only a fallback hint when the content is ambiguous.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.android_netsec import (
    parse_network_security_config,
)
from cbom_binary_scanner._internal.artifact_config.apache_config import parse_apache_config
from cbom_binary_scanner._internal.artifact_config.certificates import (
    PEM_CERTIFICATE_MARKER,
    cryptography_available,
    find_standalone_pem_keys,
    parse_der_key,
    parse_x509_certificate,
    pem_key_algorithms,
)
from cbom_binary_scanner._internal.artifact_config.der_scan import find_der_material
from cbom_binary_scanner._internal.artifact_config.haproxy_config import parse_haproxy_config
from cbom_binary_scanner._internal.artifact_config.include_resolver import IncludeContext
from cbom_binary_scanner._internal.artifact_config.java_security import (
    parse_java_security_policy,
)
from cbom_binary_scanner._internal.artifact_config.keystores import (
    open_with_documented_default,
    parse_jks,
    parse_pkcs12,
    pyjks_available,
)
from cbom_binary_scanner._internal.artifact_config.nginx_config import parse_nginx_config
from cbom_binary_scanner._internal.artifact_config.openssl_config import parse_openssl_config
from cbom_binary_scanner._internal.artifact_config.signatures import (
    apk_signers,
    is_jar_signature,
    jar_signers,
    pe_signature_range,
    pe_signers,
)
from cbom_binary_scanner._internal.artifact_config.spring_config import (
    parse_spring_boot_ssl_properties,
    parse_spring_security_xml,
    yaml_available,
)
from cbom_binary_scanner._internal.artifact_config.ssh_config import parse_ssh_config
from cbom_binary_scanner._internal.artifact_config.ssh_keys import MARK_BEGIN, find_ssh_keys
from cbom_binary_scanner._internal.artifact_config.tls_policy import ServerConfigResult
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

# Server configurations are read in full (up to this many bytes): their TLS directives are as
# likely to sit at the end of a long file as at the start, unlike the small policy files above.
_SERVER_CONFIG_MAX_BYTES = 1 << 20

# Content markers, each anchored to a directive at the start of a line so that a comment, a
# string or an unrelated file that merely mentions `ssl_protocols` is not a configuration.
_NGINX_RE = re.compile(
    rb"(?:^|[;{])\s*ssl_(?:protocols|ciphers|ecdh_curve|dhparam|conf_command)\s", re.MULTILINE
)
_APACHE_RE = re.compile(
    rb"^\s*(?:SSLProtocol|SSLCipherSuite|SSLOpenSSLConfCmd)\s", re.MULTILINE | re.IGNORECASE
)
_HAPROXY_RE = re.compile(
    rb"^\s*(?:ssl-default-bind-(?:ciphers|ciphersuites|options|curves)|ssl-dh-param-file"
    rb"|tune\.ssl\.default-dh-param)\s"
    rb"|^\s*bind\s+\S+.*\sssl\s",
    re.MULTILINE,
)
_SSH_ALGORITHM_RE = re.compile(
    rb"^\s*(?:Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms"
    rb"|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostbasedAcceptedAlgorithms"
    rb"|GSSAPIKexAlgorithms)\s*[=\s]\s*\S",
    re.MULTILINE | re.IGNORECASE,
)
_SSH_CONTEXT_RE = re.compile(
    rb"^\s*(?:Port|PermitRootLogin|PasswordAuthentication|Subsystem|HostKey|UsePAM|AllowUsers"
    rb"|X11Forwarding|ListenAddress|AuthorizedKeysFile|StrictHostKeyChecking|IdentityFile"
    rb"|ForwardAgent|Host|Match|Protocol)\b",
    re.MULTILINE | re.IGNORECASE,
)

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


# A PEM certificate block: the marker at the start of the data or of a line (leading spaces
# allowed, as in configuration files that embed one).
_PEM_BLOCK_START = re.compile(rb"(?:\A|\n)[ \t]*" + re.escape(PEM_CERTIFICATE_MARKER))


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
    elif _PEM_BLOCK_START.search(data):
        # Only a certificate block that failed to parse is a failed
        # certificate; a standalone key file is not one. A block starts a line:
        # the marker as a string constant (CPython's `ssl.pyc`, `PEM_HEADER`)
        # is not a certificate (yt-dlp, mitmproxy bundles).
        coverage.append(CoverageFlag.CERT_PARSE_FAILED)

    findings.extend(find_standalone_pem_keys(data))
    findings.extend(SpecificAlgorithm(name=name) for name in pem_key_algorithms(data))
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


def _from_server_config(source: str, result: ServerConfigResult) -> ArtifactConfigResult:
    """Convert a server-config parser result; unresolved includes become coverage flags."""
    coverage: list[CoverageFlag] = []
    if result.problems:
        coverage.append(CoverageFlag.CONFIG_INCLUDE_UNRESOLVED)
    if result.limit_hit:
        coverage.append(CoverageFlag.CONFIG_LIMIT_REACHED)
    return ArtifactConfigResult(
        findings=tuple(result.findings), coverage=tuple(coverage), source=source
    )


def _sniff_server_config(
    data: bytes, filename: str, include: IncludeContext | None
) -> ArtifactConfigResult | None:
    """nginx, Apache httpd, HAProxy and OpenSSH configurations, by anchored content markers."""
    window = data[:_SERVER_CONFIG_MAX_BYTES]
    if not _looks_like_text(window[:_TEXT_SNIFF_MAX_BYTES]):
        return None
    text = window.decode("utf-8", errors="replace")
    if _NGINX_RE.search(window):
        return _from_server_config("nginx_config", parse_nginx_config(text, include))
    if _APACHE_RE.search(window):
        return _from_server_config("apache_config", parse_apache_config(text, include))
    if _HAPROXY_RE.search(window):
        return _from_server_config("haproxy_config", parse_haproxy_config(text, include))
    if _SSH_ALGORITHM_RE.search(window) and (
        "ssh" in filename.lower() or len(_SSH_CONTEXT_RE.findall(window)) >= 2
    ):
        return _from_server_config("ssh_config", parse_ssh_config(text, include))
    return None


_PEM_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN DSA PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN PUBLIC KEY-----",
)
_EXECUTABLE_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                     b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")  # fmt: skip


def _signed_or_compiled_material(data: bytes, filename: str) -> ArtifactConfigResult | None:
    """Dossier 0032. A JAR / APK v1 signature member, an APK's signing block, or an executable:
    its signature's certificates (code-signing / timestamping), DER certificates and keys
    compiled into it (embedded), and -- as before -- PEM blocks in it. None: nothing found here,
    the format sniffing below goes on."""
    findings: list[ArtifactConfigFinding] = []
    coverage: list[CoverageFlag] = []
    if is_jar_signature(filename):
        findings.extend(jar_signers(data))
        source = "code_signing"
    elif data[:4] == b"PK\x03\x04":
        findings.extend(apk_signers(data))
        source = "code_signing"
    elif data.startswith(_EXECUTABLE_MAGIC):
        signature = pe_signature_range(data)
        findings.extend(pe_signers(data))
        scan = find_der_material(data, "embedded", (signature,) if signature else ())
        findings.extend(scan.findings)
        if scan.truncated:
            coverage.append(CoverageFlag.DER_SCAN_LIMIT_REACHED)
        if PEM_CERTIFICATE_MARKER in data or any(m in data for m in _PEM_KEY_MARKERS):
            pem_findings, pem_coverage = _parse_certificate_and_key_findings(data)
            findings.extend(pem_findings)
            coverage.extend(pem_coverage)
        source = "certificate_or_key"
    else:
        return None
    if not findings and not coverage:
        return None
    return ArtifactConfigResult(findings=tuple(findings), coverage=tuple(coverage), source=source)


def find_artifact_config(
    data: bytes, filename: str, include: IncludeContext | None = None
) -> ArtifactConfigResult:
    """Sniff `data` against each M4 format, most specific first, and return the first match.

    Returns parser results or a "recognized but not parsed" coverage flag.
    `filename` is used only to tell Spring `.properties` from `.yml`, and as a
    last hint for unmatched plain text.
    """
    if not data:
        return ArtifactConfigResult(findings=(), coverage=())

    # --- Stage 0: signatures and DER compiled into executables and packages (dossier 0032) ---
    signed = _signed_or_compiled_material(data, filename)
    if signed is not None:
        return signed

    # --- Stage 1: certificates, keystores, standalone keys (binary/PEM) ---

    if PEM_CERTIFICATE_MARKER in data or any(marker in data for marker in _PEM_KEY_MARKERS):
        findings, coverage = _parse_certificate_and_key_findings(data)
        return ArtifactConfigResult(
            findings=tuple(findings), coverage=tuple(coverage), source="certificate_or_key"
        )

    if MARK_BEGIN in data[:_CONTENT_LOOKUP_MAX_BYTES]:
        return ArtifactConfigResult(
            findings=find_ssh_keys(data[:_CONTENT_LOOKUP_MAX_BYTES]), coverage=(), source="ssh_key"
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
        der_key = parse_der_key(data)
        if der_key is not None:
            return ArtifactConfigResult(
                findings=(der_key,), coverage=(), source="certificate_or_key"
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

    # Server configurations first: an nginx `ssl_conf_command Ciphersuites ...` and an Apache
    # `SSLOpenSSLConfCmd CipherString ...` contain the words the OpenSSL-config sniff keys on.
    server_result = _sniff_server_config(data, filename, include)
    if server_result is not None and (server_result.findings or server_result.coverage):
        return server_result

    ssh_keys = find_ssh_keys(window)
    if ssh_keys:
        return ArtifactConfigResult(findings=ssh_keys, coverage=(), source="ssh_key")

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
