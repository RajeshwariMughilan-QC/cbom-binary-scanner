from __future__ import annotations

from cbom_binary_scanner._internal.cbom.pqc_classifier import classify


def test_classify_rsa_matches_architecture_doc_table() -> None:
    result = classify("RSA")
    assert result.nist_quantum_security_level == 0
    assert result.harvest_now_decrypt_later is True
    assert result.oid == "1.2.840.113549.1.1.1"


def test_classify_aes_256_is_resistant() -> None:
    result = classify("AES-256")
    assert result.nist_quantum_security_level == 5
    assert result.oid == "2.16.840.1.101.3.4.1.46"


def test_classify_bare_aes_leaves_level_empty() -> None:
    result = classify("AES")
    assert result.nist_quantum_security_level is None
    assert result.primitive == "block-cipher"


def test_classify_unrecognized_name_is_honestly_unclassified() -> None:
    result = classify("NotARealAlgorithm")
    assert result.primitive is None
    assert result.nist_quantum_security_level is None
    assert result.oid is None
    assert result.source is None


def test_classify_never_raises_on_empty_string() -> None:
    result = classify("")
    assert result.source is None


def test_classify_accepts_parameters_argument_without_using_it_yet() -> None:
    from cbom_binary_scanner._internal.evidence import CryptoParameters

    result = classify("AES", CryptoParameters(mode="GCM"))
    assert result.nist_quantum_security_level is None
