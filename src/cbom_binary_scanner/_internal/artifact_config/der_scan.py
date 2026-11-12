"""Certificates and keys compiled into a binary as raw DER (dossier 0032).

PEM blocks are found anywhere already (`scanner.py`); DER has no armour, so a candidate is a
position where the bytes have the shape of one of three structures:

- an X.509 certificate: `SEQUENCE { SEQUENCE (TBSCertificate) { [0] { INTEGER 2 } ...`
  (a v3 certificate: `30 82 LL LL 30 82 LL LL A0 03 02 01 02`);
- a PKCS#8 / PKCS#1 / SEC1 private key: `SEQUENCE { INTEGER 0 | 1, ...`;
- a SubjectPublicKeyInfo: `SEQUENCE { SEQUENCE { OID rsaEncryption | id-ecPublicKey | ...`.

A candidate counts only when its outer length fits the data and `cryptography` parses exactly
those bytes -- a coincidental `30 82` almost never survives both. The scan is bounded (positions
tried, findings kept) and reports when a bound was reached.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace

from cbom_binary_scanner._internal.artifact_config.certificates import (
    cryptography_available,
    parse_der_key,
    parse_x509_certificate,
)
from cbom_binary_scanner._internal.evidence import CertificateMaterial, RelatedCryptoMaterial

# A DER SEQUENCE with a definite length (short form, or one / two length bytes) whose content
# starts with what the three structures above start with.
# A certificate under 256 bytes (a small EC one) has one-byte lengths: `30 81 LL 30 81 LL`.
_CERTIFICATE = re.compile(
    rb"\x30(?:\x82(?P<l2>..)|\x81(?P<l1>.))\x30(?:\x82..|\x81.)\xa0\x03\x02\x01[\x00-\x02]", re.S
)
# PKCS#8 (version 0, then the AlgorithmIdentifier SEQUENCE), PKCS#1 RSA (version 0, then the
# modulus INTEGER) and SEC1 EC (version 1, then the key OCTET STRING -- what OpenSSL writes).
_PRIVATE_KEY = re.compile(
    rb"\x30(?:\x82(?P<l2>..)|\x81(?P<l1>.))\x02\x01(?:\x00[\x30\x02]|\x01\x04)", re.S
)
_PUBLIC_KEY = re.compile(
    rb"\x30(?:\x82(?P<l2>..)|\x81(?P<l1>.)|(?P<l0>[\x20-\x7f]))\x30[\x0d\x13\x05]\x06"
    rb"(?:\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01|\x07\x2a\x86\x48\xce\x3d\x02\x01"
    rb"|\x03\x2b\x65[\x70\x71\x6e\x6f])",
    re.S,
)
Material = CertificateMaterial | RelatedCryptoMaterial
MAX_CANDIDATES = 20_000  # parse attempts per file
MAX_FINDINGS = 500


@dataclass(frozen=True)
class DerScan:
    findings: tuple[Material, ...]
    truncated: bool  # a bound was reached: there may be more


def _length(m: re.Match[bytes]) -> tuple[int, int] | None:
    """(header length, content length) of the SEQUENCE the match starts at."""
    groups = m.groupdict()
    if groups.get("l2") is not None:
        return 4, int.from_bytes(groups["l2"], "big")
    if groups.get("l1") is not None:
        return 3, groups["l1"][0]
    if groups.get("l0") is not None:
        return 2, groups["l0"][0]
    return None


def certificate_spans(data: bytes) -> list[tuple[int, int]]:
    """(start, end) of every certificate-shaped DER SEQUENCE in `data` (shape only)."""
    spans = []
    for m in _CERTIFICATE.finditer(data):
        size = _length(m)
        if size is not None:
            spans.append((m.start(), m.start() + size[0] + size[1]))
    return spans


def find_der_material(
    data: bytes, purpose: str = "embedded", skip: tuple[tuple[int, int], ...] = ()
) -> DerScan:
    """Every certificate and key in `data` (outside the `skip` ranges), deduplicated by bytes."""
    if not cryptography_available():
        return DerScan((), False)
    found: list[Material] = []
    seen: set[bytes] = set()
    tried = 0
    covered: list[tuple[int, int]] = list(skip)

    def inside(at: int) -> bool:
        return any(start <= at < end for start, end in covered)

    patterns = ((_CERTIFICATE, "certificate"), (_PRIVATE_KEY, "key"), (_PUBLIC_KEY, "key"))
    for pattern, kind in patterns:
        for m in pattern.finditer(data):
            if tried >= MAX_CANDIDATES or len(found) >= MAX_FINDINGS:
                return DerScan(tuple(found), True)
            at = m.start()
            if inside(at):
                continue
            size = _length(m)
            if size is None or at + size[0] + size[1] > len(data):
                continue
            blob = data[at : at + size[0] + size[1]]
            tried += 1
            digest = hashlib.sha256(blob).digest()
            if digest in seen:
                continue
            material: Material | None
            if kind == "certificate":
                cert = parse_x509_certificate(blob)
                material = replace(cert, purpose=purpose) if cert is not None else None
            else:
                material = parse_der_key(blob)
            if material is None:
                continue
            seen.add(digest)
            covered.append((at, at + len(blob)))  # a key inside a certificate is the certificate's
            found.append(material)
    return DerScan(tuple(found), False)
