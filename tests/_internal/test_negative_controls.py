"""Negative controls and the name-precision rules (dossier 0028).

Programs with no cryptography must produce no crypto asset; the full gate over every crypto-bench
negative is `scripts/negative_gate.py`."""

from __future__ import annotations

import logging
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.evidence import (
    NAME_ONLY_SYMBOL,
    SHARED_INITIAL_VALUE,
    Confidence,
    CoverageFlag,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.native.api_markers import symbol_tokens
from cbom_binary_scanner._internal.native.symbol_rules import attribute_symbol_table
from cbom_binary_scanner._internal.result import ScanResult

_NEGATIVES = Path(__file__).resolve().parents[1] / "fixtures" / "negatives"
_LOGGER = logging.getLogger("test")


def _scan(path: Path) -> ScanResult:
    return pipeline.scan_artifact(
        path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )


@pytest.mark.parametrize(
    "binary", sorted(p for p in _NEGATIVES.iterdir() if p.suffix != ".md"), ids=lambda p: p.name
)
def test_a_program_without_cryptography_reports_none(binary: Path) -> None:
    result = _scan(binary)
    assert [a.to_dict() for a in result.assets] == []


def test_a_programs_own_crypto_named_function_is_a_coverage_note() -> None:
    """`aes_encrypt` and `rsa_sign_stub` defined in the program, nothing else for AES or RSA:
    kept as evidence, out of the asset list, named in a coverage note."""
    result = _scan(_NEGATIVES / "aes_encrypt_function_name_decoy__gcc-O0")
    notes = [c.detail for c in result.coverage if c.flag is CoverageFlag.NAME_ONLY_CRYPTO_SYMBOLS]
    assert notes == ["aes_encrypt, rsa_sign_stub"]
    assert {r.finding_type for r in result.evidence} == {NAME_ONLY_SYMBOL}


def test_a_source_file_name_is_not_a_function_name() -> None:
    data = b"\x00aes_encrypt_function_name_decoy.c\x00main\x00"
    assert "aes_encrypt_function_name_decoy" not in symbol_tokens(data)
    # The same stem also used as a name elsewhere is still a name.
    assert "aes_encrypt" in symbol_tokens(b"\x00aes_encrypt.c\x00aes_encrypt\x00")


def test_a_rust_mangling_hash_is_not_a_name() -> None:
    """`17h413cf9406508a52b` ends every Rust legacy-mangled path; `a52b` was read as A5/2."""
    hits = attribute_symbol_table(
        ["_ZN3std2io5stdio6_print17h413cf9406508a52bE", "_ZN4ring3aes7encrypt17h0123456789abcdefE"]
    )
    assert ("a5/2", "h413cf9406508a52b") not in hits
    assert ("aes", "ring::aes") in hits  # a crate's real path still counts


def test_go_runtime_chacha8_is_runtime_provided() -> None:
    record = build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="hello",
        containment_chain=(),
        location=Location(function="internal/chacha8rand.block"),
        algorithm=SpecificAlgorithm(name="salsa20-family"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS,
        confidence=Confidence.MEDIUM,
        operation="block",
        detection_method="insn-constants:salsa20-family-sigma:4/4",
    )
    (marked,) = pipeline._go_runtime_provided([record])
    assert marked.provided_by is not None and marked.provided_by.scope == "runtime"
    app = pipeline._go_runtime_provided([replace(record, location=Location(function="main.main"))])
    assert app[0].provided_by is None


def _hash_record(name: str, method: str) -> EvidenceRecord:
    return build_algorithm_evidence(
        evidence_id=f"{name}-{method}",
        artifact_path="lib",
        containment_chain=(),
        location=Location(),
        algorithm=SpecificAlgorithm(name=name),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N3_CONSTANTS,
        confidence=Confidence.MEDIUM,
        detection_method=method,
    )


def test_a_sha2_initial_value_alone_is_not_sha2() -> None:
    """BLAKE3 and BLAKE2s start from SHA-256's initial value, BLAKE2b from SHA-512's; SHA-2
    itself also needs its round constants (libblake3: SHA-256 reported from the IV alone)."""
    alone = [_hash_record("sha-256", "yara:initial_hash"), _hash_record("blake3", "yara:iv")]
    assert pipeline._mark_shared_iv_only(alone) == ["sha-256"]
    assert alone[0].finding_type == SHARED_INITIAL_VALUE
    real = [
        _hash_record("sha-256", "yara:initial_hash"),
        _hash_record("sha-256", "insn-constants:sha256-round-constants:16/64"),
    ]
    assert pipeline._mark_shared_iv_only(real) == []
    # SHA-384's round constants are SHA-512's: they confirm a SHA-512 initial value.
    family = [_hash_record("sha-512", "yara:initial_hash"), _hash_record("sha-384", "api-symbol:x")]
    assert pipeline._mark_shared_iv_only(family) == []


def test_a_sha2_initial_value_without_a_sharing_hash_is_kept() -> None:
    """ring and LibreSSL store the round constants interleaved (CRYPTOGAMS), which the table
    profile misses: with no BLAKE in the file the initial value is still SHA-2."""
    record = [_hash_record("sha-256", "yara:initial_hash")]
    assert pipeline._mark_shared_iv_only(record) == []


def test_round_constants_with_doubled_rows_are_found() -> None:
    """CRYPTOGAMS x86-64 assembly (ring, OpenSSL) writes each 16-byte row of K256/K512 twice."""
    from cbom_binary_scanner._internal.native.constants import scan_constants
    from cbom_binary_scanner._internal.x1.derivations import (
        compute_sha256_round_constants,
        compute_sha512_round_constants,
        rows_doubled,
    )

    data = (
        b"\x00" * 64
        + rows_doubled(compute_sha256_round_constants())
        + b"\x00" * 64
        + rows_doubled(compute_sha512_round_constants())
    )
    found = {(h.registry_ref, h.marker_name) for h in scan_constants(data)}
    assert ("sha256-compression", "round_constants_rows_doubled") in found
    assert ("sha512-compression", "round_constants_rows_doubled") in found
