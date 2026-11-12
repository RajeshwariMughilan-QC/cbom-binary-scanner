"""Code-signing certificates (dossier 0032): Windows Authenticode, APK signing blocks, signed JARs.

Each reader finds the bytes of a file's signature and hands them to the DER finder
(`der_scan.find_der_material`), which takes every certificate inside: the signer, its chain,
and -- nested in unsigned attributes -- a second (dual) signature and the timestamp authority's
chain. A certificate whose extended key usage is time stamping is marked `timestamping`, every
other one `code-signing` (decision 1).

- PE: the certificate table (data directory 4; a *file offset*, not an RVA): `WIN_CERTIFICATE`
  entries, PKCS#7 SignedData (Microsoft, "The Attribute Certificate Table").
- APK v2 / v3 / v3.1: the `APK Sig Block 42` before the ZIP central directory (AOSP, "APK
  Signature Scheme v2").
- JAR and APK v1: `META-INF/*.RSA` / `*.DSA` / `*.EC`, PKCS#7 SignedData.
"""

from __future__ import annotations

import re
import struct
from dataclasses import replace

from cbom_binary_scanner._internal.artifact_config.der_scan import (
    DerScan,
    Material,
    certificate_spans,
    find_der_material,
)
from cbom_binary_scanner._internal.evidence import CertificateMaterial

_JAR_SIGNATURE = re.compile(r"(^|/)META-INF/[^/]+\.(RSA|DSA|EC)$", re.IGNORECASE)
_APK_MAGIC = b"APK Sig Block 42"


def _purposes(scan: DerScan, blob: bytes) -> tuple[Material, ...]:
    """Mark each certificate code-signing or timestamping; keys inside a signature are not kept
    (a signature carries certificates, not keys of its own)."""
    out: list[Material] = []
    timestamping = _timestamping_serials(blob)
    for material in scan.findings:
        if isinstance(material, CertificateMaterial):
            purpose = "timestamping" if material.serial_number in timestamping else "code-signing"
            out.append(replace(material, purpose=purpose))
    return tuple(out)


def _timestamping_serials(blob: bytes) -> set[str | None]:
    """Serial numbers of the certificates in `blob` whose extended key usage is time stamping."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    serials: set[str | None] = set()
    for start, end in certificate_spans(blob):
        try:
            cert = x509.load_der_x509_certificate(blob[start:end])
            usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except (ValueError, x509.ExtensionNotFound):
            continue
        if ExtendedKeyUsageOID.TIME_STAMPING in usage:
            serials.add(str(cert.serial_number))
    return serials


def pe_signature_range(data: bytes) -> tuple[int, int] | None:
    """(start, end) of a PE file's certificate table, or None (unsigned, not a PE, malformed)."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe : pe + 4] != b"PE\0\0":
        return None
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    # The data directories follow the optional header's fixed part: 96 bytes in PE32, 112 in
    # PE32+.
    fixed = {0x10B: 96, 0x20B: 112}.get(magic)
    if fixed is None:
        return None
    directories = optional + fixed
    if directories + 5 * 8 > len(data):
        return None
    offset, size = struct.unpack_from("<II", data, directories + 4 * 8)
    if size == 0 or offset == 0 or offset + size > len(data):
        return None
    return offset, offset + size


def pe_signers(data: bytes) -> tuple[Material, ...]:
    region = pe_signature_range(data)
    if region is None:
        return ()
    blob = data[region[0] : region[1]]
    return _purposes(find_der_material(blob), blob)


def apk_signing_block_range(data: bytes) -> tuple[int, int] | None:
    """(start, end) of an APK Signing Block: found from the end-of-central-directory record."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if eocd < 0 or eocd + 20 > len(data):
        return None
    central = struct.unpack_from("<I", data, eocd + 16)[0]
    if central < 24 or central > len(data) or data[central - 16 : central] != _APK_MAGIC:
        return None
    size = struct.unpack_from("<Q", data, central - 24)[0]
    start = central - size - 8
    return (start, central) if 0 <= start < central else None


def apk_signers(data: bytes) -> tuple[Material, ...]:
    region = apk_signing_block_range(data)
    if region is None:
        return ()
    blob = data[region[0] : region[1]]
    return _purposes(find_der_material(blob), blob)


def is_jar_signature(name: str) -> bool:
    return bool(_JAR_SIGNATURE.search(name.replace("\\", "/")))


def jar_signers(data: bytes) -> tuple[Material, ...]:
    """A `META-INF/*.RSA` (or DSA / EC) member: PKCS#7 SignedData."""
    return _purposes(find_der_material(data), data)
