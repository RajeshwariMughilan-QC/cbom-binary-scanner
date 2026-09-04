from __future__ import annotations

from cbom_binary_scanner._internal.cbom.crypto_registry import lookup, oid_for


def test_rsa_is_broken_level_zero() -> None:
    entry = lookup("RSA")
    assert entry is not None
    assert entry.nist_quantum_security_level == 0
    assert entry.primitive == "pke"


def test_ecdsa_dsa_ecdh_are_all_level_zero() -> None:
    for name in ("ECDSA", "DSA", "ECDH", "X25519", "Ed25519"):
        entry = lookup(name)
        assert entry is not None, name
        assert entry.nist_quantum_security_level == 0


def test_md5_and_sha1_are_level_zero() -> None:
    assert lookup("MD5").nist_quantum_security_level == 0  # type: ignore[union-attr]
    assert lookup("SHA-1").nist_quantum_security_level == 0  # type: ignore[union-attr]


def test_bare_aes_has_no_quantum_level_key_size_unknown() -> None:
    entry = lookup("AES")
    assert entry is not None
    assert entry.nist_quantum_security_level is None
    assert entry.classical_security_level is None


def test_rijndael_matches_bare_aes_treatment() -> None:
    entry = lookup("Rijndael")
    assert entry is not None
    assert entry.nist_quantum_security_level is None


def test_aes_256_is_category_five() -> None:
    entry = lookup("AES-256")
    assert entry is not None
    assert entry.nist_quantum_security_level == 5
    assert entry.classical_security_level == 256


def test_aes_128_is_category_one() -> None:
    entry = lookup("AES128")
    assert entry is not None
    assert entry.nist_quantum_security_level == 1


def test_sha256_is_category_two_sha384_is_category_four() -> None:
    sha256 = lookup("SHA256")
    sha384 = lookup("SHA-384")
    assert sha256 is not None and sha256.nist_quantum_security_level == 2
    assert sha384 is not None and sha384.nist_quantum_security_level == 4


def test_hmac_sha256_matches_sha256_category() -> None:
    entry = lookup("HMACSHA256")
    assert entry is not None
    assert entry.nist_quantum_security_level == 2
    assert entry.primitive == "mac"


def test_tripledes_and_desede_are_the_same_algorithm() -> None:
    tripledes = lookup("TripleDES")
    desede = lookup("DESede")
    assert tripledes is not None and desede is not None
    assert tripledes.nist_quantum_security_level is None
    assert tripledes.classical_security_level == 112
    assert tripledes.migration_replacement == "AES-256"
    assert desede.classical_security_level == 112


def test_ml_kem_768_is_category_three() -> None:
    entry = lookup("ML-KEM-768")
    assert entry is not None
    assert entry.nist_quantum_security_level == 3
    assert entry.algorithm_family == "ML-KEM"


def test_bare_ml_kem_has_no_parameter_set_level() -> None:
    entry = lookup("ML-KEM")
    assert entry is not None
    assert entry.nist_quantum_security_level is None


def test_kyber_normalizes_to_ml_kem_family() -> None:
    entry = lookup("Kyber")
    assert entry is not None
    assert entry.algorithm_family == "ML-KEM"


def test_dilithium_normalizes_to_ml_dsa_family() -> None:
    entry = lookup("Dilithium")
    assert entry is not None
    assert entry.algorithm_family == "ML-DSA"


def test_falcon_has_no_standardized_family_but_is_recognized() -> None:
    entry = lookup("Falcon")
    assert entry is not None
    assert entry.algorithm_family is None
    assert entry.nist_quantum_security_level is None


def test_unrecognized_name_returns_none() -> None:
    assert lookup("TotallyMadeUpAlgorithm") is None


def test_lookup_is_punctuation_and_case_insensitive() -> None:
    assert lookup("sha-256") == lookup("SHA256") == lookup("Sha 256")


def test_oid_for_reuses_x1_verified_oids() -> None:
    assert oid_for("RSA") == "1.2.840.113549.1.1.1"
    assert oid_for("SHA256") == "2.16.840.1.101.3.4.2.1"
    assert oid_for("AES-256") == "2.16.840.1.101.3.4.1.46"
    assert oid_for("ML-KEM-768") == "2.16.840.1.101.3.4.4.2"
    assert oid_for("ML-DSA-65") == "2.16.840.1.101.3.4.3.18"


def test_oid_for_unmapped_name_is_none() -> None:
    assert oid_for("DES") is None
    assert oid_for("TotallyMadeUpAlgorithm") is None


def test_x1_registry_ref_style_curve_names_are_recognized() -> None:
    # x1's N3b bignum scanner reports SpecificAlgorithm.name = registry_ref
    # (confirmed in pipeline.py) — a distinct naming convention ("curve25519",
    # "secp256r1", ...) from the JVM/.NET resolvers' names, already real,
    # reachable evidence today.
    for name in ("curve25519", "secp256r1", "secp384r1", "secp256k1", "modp-group-14"):
        entry = lookup(name)
        assert entry is not None, name
        assert entry.nist_quantum_security_level == 0


def test_x1_ed25519_registry_ref_matches_jvm_style_name() -> None:
    assert lookup("ed25519") == lookup("Ed25519")


def test_x1_aes_256_gcm_registry_ref_is_category_five() -> None:
    entry = lookup("aes-256-gcm")
    assert entry is not None
    assert entry.nist_quantum_security_level == 5


def test_oid_for_x1_curve_names_matches_x1_profiles() -> None:
    assert oid_for("curve25519") == "1.3.101.110"
    assert oid_for("secp256r1") == "1.2.840.10045.3.1.7"
    assert oid_for("modp-group-14") == "1.2.840.113549.1.3.1"


# --- Phase 3 (gap-closure roadmap): X1 breadth expansion ------------------


def test_rsa_pss_and_oaep_are_broken_level_zero_like_plain_rsa() -> None:
    for name in ("RSA-PSS", "RSA-OAEP"):
        entry = lookup(name)
        assert entry is not None, name
        assert entry.nist_quantum_security_level == 0


def test_new_curves_and_group16_are_broken_level_zero() -> None:
    for name in ("secp521r1", "x448", "ed448", "modp-group-16"):
        entry = lookup(name)
        assert entry is not None, name
        assert entry.nist_quantum_security_level == 0


def test_chacha20_poly1305_is_category_five_same_bucket_as_aes256() -> None:
    entry = lookup("chacha20-poly1305")
    assert entry is not None
    assert entry.nist_quantum_security_level == 5
    assert entry.classical_security_level == 256


def test_sha1_384_512_categories_match_architecture_doc_table() -> None:
    expected = {"sha-1": 0, "sha-384": 4, "sha-512": 5}
    for name, level in expected.items():
        entry = lookup(name)
        assert entry is not None, name
        assert entry.nist_quantum_security_level == level, name


def test_ml_kem_512_1024_and_ml_dsa_44_87_have_the_right_categories() -> None:
    expected = {
        "ml-kem-512": 1,
        "ml-kem-1024": 5,
        "ml-dsa-44": 2,
        "ml-dsa-87": 5,
    }
    for name, level in expected.items():
        entry = lookup(name)
        assert entry is not None, name
        assert entry.nist_quantum_security_level == level, name


def test_oid_for_new_profiles_matches_x1_profiles() -> None:
    assert oid_for("RSA-PSS") == "1.2.840.113549.1.1.10"
    assert oid_for("RSA-OAEP") == "1.2.840.113549.1.1.7"
    assert oid_for("secp521r1") == "1.3.132.0.35"
    assert oid_for("x448") == "1.3.101.111"
    assert oid_for("ed448") == "1.3.101.113"
    assert oid_for("modp-group-16") == "1.2.840.113549.1.3.1"
    assert oid_for("sha-1") == "1.3.14.3.2.26"
    assert oid_for("sha-384") == "2.16.840.1.101.3.4.2.2"
    assert oid_for("sha-512") == "2.16.840.1.101.3.4.2.3"
    assert oid_for("ml-kem-512") == "2.16.840.1.101.3.4.4.1"
    assert oid_for("ml-kem-1024") == "2.16.840.1.101.3.4.4.3"
    assert oid_for("ml-dsa-44") == "2.16.840.1.101.3.4.3.17"
    assert oid_for("ml-dsa-87") == "2.16.840.1.101.3.4.3.19"


def test_oid_for_chacha20_poly1305_is_none_honestly() -> None:
    """No widely-recognized ASN.1 OID exists for this AEAD construction —
    None here is the honest answer, not a gap to silently paper over."""
    assert oid_for("chacha20-poly1305") is None


def test_slh_dsa_sha2_128s_is_category_one() -> None:
    entry = lookup("SLH-DSA-SHA2-128S")
    assert entry is not None
    assert entry.nist_quantum_security_level == 1
    assert oid_for("SLH-DSA-SHA2-128S") == "2.16.840.1.101.3.4.3.20"


def test_bare_slhdsa_still_has_no_parameter_set_level() -> None:
    """The bare 'SLH-DSA' entry must stay level-empty even after adding the
    128s parameter-set entry — they're distinct keys, not aliases."""
    entry = lookup("SLH-DSA")
    assert entry is not None
    assert entry.nist_quantum_security_level is None
