"""Tests for vocabulary management, alias resolution, and category validation."""

import pytest
from scorer.vocabulary import Vocabulary


def test_vocabulary_loading(vocab: Vocabulary):
    ids = vocab.list_all_ids()
    assert len(ids) >= 100, f"Expected at least 100 algorithms, got {len(ids)}"
    assert "AES-256-GCM" in ids
    assert "SHA-256" in ids
    assert "RSA-2048" in ids
    assert "ChaCha20-Poly1305" in ids


def test_no_duplicate_aliases(vocab: Vocabulary):
    """Ensure no two canonical algorithms claim the exact same alias."""
    seen: dict[str, str] = {}
    duplicates: list[tuple[str, str, str]] = []

    for alg_id, item in vocab.algorithms.items():
        aliases = set([alg_id] + item.get("aliases", []))
        for a in aliases:
            norm_a = a.strip().lower()
            if norm_a in seen and seen[norm_a] != alg_id:
                duplicates.append((norm_a, seen[norm_a], alg_id))
            seen[norm_a] = alg_id

    assert not duplicates, f"Found duplicate aliases across algorithms: {duplicates}"


def test_case_insensitive_lookup(vocab: Vocabulary):
    assert vocab.canonical_id("aes-256-gcm") == "AES-256-GCM"
    assert vocab.canonical_id("AES-256-GCM") == "AES-256-GCM"
    assert vocab.canonical_id("sha256") == "SHA-256"
    assert vocab.canonical_id("CALG_AES_256") == "AES-256-CBC"
    assert vocab.canonical_id("BCRYPT_AES_ALGORITHM") == "AES"


def test_family_lookup(vocab: Vocabulary):
    assert vocab.get_family("AES-256-GCM") == "AES"
    assert vocab.get_family("SHA-256") == "SHA-2"
    assert vocab.get_family("RSA-2048") == "RSA"
    assert vocab.get_family("ChaCha20-Poly1305") == "ChaCha20"
    assert vocab.get_family("secp256r1") == "ECC-Curve"
    assert vocab.get_family("ML-KEM-768") == "ML-KEM"


def test_unknown_alias_returns_none(vocab: Vocabulary):
    assert vocab.canonical_id("non_existent_crypto_cipher_xyz") is None
    assert vocab.get_family("non_existent_crypto_cipher_xyz") is None


def test_section_4_required_algorithms_present(vocab: Vocabulary):
    """Verify presence of key algorithms listed in benchmark spec Section 4."""
    required = [
        "AES-128", "AES-256", "DES", "3DES", "Blowfish", "ChaCha20",
        "ChaCha20-Poly1305", "MD5", "SHA-1", "SHA-256", "SHA-512",
        "HMAC-SHA256", "PBKDF2", "RSA-2048", "ECDSA", "secp256r1",
        "ML-KEM-768", "TLS-1.2", "TLS-1.3", "SSH-2"
    ]
    missing = [req for req in required if req not in vocab.algorithms]
    assert not missing, f"Missing required Section 4 algorithms in vocabulary: {missing}"


def test_categories_validation(vocab: Vocabulary):
    cats = vocab.list_all_categories()
    assert len(cats) >= 10
    assert vocab.is_category_valid("native-constants")
    assert vocab.is_category_valid("native-api")
    assert vocab.is_category_valid("jvm-api")
    assert vocab.is_category_valid("config-tls")
    assert vocab.is_category_valid("all")
    assert not vocab.is_category_valid("invalid_unknown_category")
