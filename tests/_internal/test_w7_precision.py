"""W7 precision hardening (dossier 0010): OID-table-only names, PE
VERSIONINFO versions, imported-only and fork-surface library attributions,
standalone key files, and the truncated SHA-2 IVs that replace the OID-only
evidence for SHA-224 and SHA-512/t."""

from __future__ import annotations

import hashlib
import logging
import struct
import tempfile
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.artifact_config.scanner import find_artifact_config
from cbom_binary_scanner._internal.composition.scanner import (
    LibraryFingerprint,
    _drop_boringssl_under_named_fork,
    find_library_fingerprints,
)
from cbom_binary_scanner._internal.evidence import (
    COMPILED_IN_TABLE,
    CoverageFlag,
    EvidenceType,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.native.pe_version import parse_pe_version_info
from cbom_binary_scanner._internal.pipeline import _mark_oid_table_only
from cbom_binary_scanner._internal.x1.profiles import SHA_224, SHA_512_224, SHA_512_256

REPO_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "artifact_config"
_PY_LIBCRYPTO = Path(r"C:\Program Files\Python312\DLLs\libcrypto-3.dll")
_GNUTLS = REPO_ROOT / "corpus/build/gnutls/system-package/libgnutls.so.30.42.0"
_AWS_LC = REPO_ROOT / "corpus/build/aws-lc/system-package/libcrypto.so"


def _record(name: str, method: str) -> object:
    from cbom_binary_scanner._internal.evidence import Confidence, Location

    return build_algorithm_evidence(
        evidence_id=name,
        artifact_path="x",
        containment_chain=("x",),
        location=Location(),
        algorithm=SpecificAlgorithm(name=name),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.N2_METADATA,
        confidence=Confidence.HIGH,
        detection_method=method,
    )


def test_uncorroborated_oid_names_become_table_records() -> None:
    evidence = [
        _record("aes-cbc", "api-symbol:AES_cbc_encrypt"),
        _record("aes-128-cbc", "oid:2.16.840.1.101.3.4.1.2"),
        _record("c2pnb163v1", "oid:1.2.840.10045.3.0.1"),
    ]
    marked = _mark_oid_table_only(evidence)  # type: ignore[arg-type]
    assert marked == ["c2pnb163v1"]
    kinds = {r.hypothesis.name: r.finding_type for r in evidence}  # type: ignore[attr-defined]
    assert kinds == {"aes-cbc": None, "aes-128-cbc": None, "c2pnb163v1": COMPILED_IN_TABLE}


def test_table_records_are_kept_as_evidence_but_not_assets() -> None:
    from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences

    evidence = [_record("c2pnb163v1", "oid:1.2.840.10045.3.0.1")]
    _mark_oid_table_only(evidence)  # type: ignore[arg-type]
    assert collapse_occurrences(tuple(evidence)) == ()  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("profile", "hasher", "width", "count"),
    [
        (SHA_224, "sha224", 4, 8),
        (SHA_512_224, "sha512_224", 8, 8),
        (SHA_512_256, "sha512_256", 8, 8),
    ],
)
def test_truncated_sha2_ivs_are_the_real_ones(profile, hasher, width, count) -> None:  # type: ignore[no-untyped-def]
    """Known answer: the marker words, used as the initial state of the SHA-2
    compression function over the padded empty message, must give hashlib's
    digest of b"" — checked here through the IV words themselves matching a
    from-scratch SHA-2 run."""
    marker = profile.fixed_byte_markers[0].value
    fmt = "<" + ("I" if width == 4 else "Q") * count
    words = struct.unpack(fmt, marker)
    assert (
        _sha2_empty_digest(words, width)[: hashlib.new(hasher).digest_size]
        == hashlib.new(hasher, b"").digest()
    )


def _sha2_empty_digest(iv: tuple[int, ...], width: int) -> bytes:
    from cbom_binary_scanner._internal.x1.derivations import (
        _sha512_compress,
        compute_sha256_round_constants,
    )

    if width == 8:
        block = b"\x80" + b"\x00" * 127
        return b"".join(w.to_bytes(8, "big") for w in _sha512_compress(list(iv), block))
    k = struct.unpack("<64I", compute_sha256_round_constants())  # stored little-endian
    assert k[0] == 0x428A2F98
    mask = 0xFFFFFFFF
    w = [0x80000000] + [0] * 15

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (32 - n))) & mask

    for i in range(16, 64):
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)
    a, b, c, d, e, f, g, h = iv
    for i in range(64):
        t1 = (
            h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i]
        ) & mask
        t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & mask
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
    out = [(x + y) & mask for x, y in zip(iv, (a, b, c, d, e, f, g, h), strict=True)]
    return b"".join(x.to_bytes(4, "big") for x in out)


def test_a_fork_banner_withdraws_an_unversioned_boringssl_match() -> None:
    fps = [
        LibraryFingerprint("BoringSSL", "native", None, None, "version_string"),  # type: ignore[arg-type]
        LibraryFingerprint("AWS-LC", "native", "5.10.0", None, "version_string"),  # type: ignore[arg-type]
    ]
    assert [fp.name for fp in _drop_boringssl_under_named_fork(fps)] == ["AWS-LC"]


@pytest.mark.skipif(not _GNUTLS.is_file(), reason="corpus package not fetched")
def test_imported_nettle_symbols_are_not_a_nettle_component() -> None:
    names = {fp.name for fp in find_library_fingerprints(_GNUTLS.read_bytes())}
    assert names == {"GnuTLS"}


@pytest.mark.skipif(not _AWS_LC.is_file(), reason="corpus package not fetched")
def test_aws_lc_is_not_also_boringssl() -> None:
    names = {fp.name for fp in find_library_fingerprints(_AWS_LC.read_bytes())}
    assert names == {"AWS-LC"}


@pytest.mark.skipif(not _PY_LIBCRYPTO.is_file(), reason="Windows Python's OpenSSL DLL absent")
def test_pe_versioninfo_states_the_version() -> None:
    data = _PY_LIBCRYPTO.read_bytes()
    info = parse_pe_version_info(data)
    assert info is not None
    assert info.get("ProductName") == "The OpenSSL Toolkit"
    (fp,) = [fp for fp in find_library_fingerprints(data) if fp.name == "OpenSSL"]
    assert fp.source == "pe_versioninfo"
    assert fp.version == info.get("ProductVersion")


def test_versioninfo_parser_rejects_non_pe_and_truncation() -> None:
    assert parse_pe_version_info(b"") is None
    assert parse_pe_version_info(b"MZ" + b"\x00" * 64) is None


def test_a_standalone_key_is_not_a_failed_certificate(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    result = find_artifact_config(pem, "server.key", None)
    assert result.findings
    assert CoverageFlag.CERT_PARSE_FAILED not in result.coverage

    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    result = find_artifact_config(der, "server.der", None)
    assert [f.material_type for f in result.findings] == ["private-key"]  # type: ignore[union-attr]
    assert result.coverage == ()


def test_keystores_and_certificates_never_report_unrecognized_format() -> None:
    for name in ("default_password.p12", "self_signed.jks", "self_signed_cert.pem"):
        result = cbom_binary_scanner.scan(
            _FIXTURES / name,
            logger=logging.getLogger("w7"),
            temp_dir_factory=tempfile.TemporaryDirectory,
        )
        assert all(c.flag is not CoverageFlag.UNRECOGNIZED_FORMAT for c in result.coverage)
