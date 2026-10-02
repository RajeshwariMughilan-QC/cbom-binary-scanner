"""The W1 recall measurement: its normalization and its reference file.

The score is only as trustworthy as the two things checked here — that the
name normalization does what its docstring says (and nothing more), and that
the reference inventory stays well-formed and points at real corpus paths.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load() -> Any:
    path = REPO_ROOT / "scripts" / "reference_recall.py"
    spec = importlib.util.spec_from_file_location("reference_recall_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("SHA-256", "sha256"),
        ("aes-128-cbc", "AES-CBC"),
        ("camellia-256-gcm", "Camellia-GCM"),
        ("DESede", "3DES"),
        ("sha256-compression", "SHA-256"),
        ("curve25519", "X25519"),
    ],
)
def test_equivalent_spellings_compare_equal(a: str, b: str) -> None:
    canonical = _load()._canonical
    assert canonical(a) == canonical(b)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("sha256-compression", "SHA-224"),  # the shared table never proves SHA-224
        ("AES", "AES-CBC"),  # a mode is a distinct finding
        ("DES", "3DES"),
        ("SHA-512", "SHA-512/256"),
    ],
)
def test_distinct_algorithms_stay_distinct(a: str, b: str) -> None:
    canonical = _load()._canonical
    assert canonical(a) != canonical(b)


def test_reference_inventory_is_well_formed() -> None:
    doc = json.loads((REPO_ROOT / "corpus" / "benchmark" / "native_reference.json").read_text())
    assert "blind manual analysis" in doc["_about"]
    assert doc["artifacts"]
    for rel_path, entry in doc["artifacts"].items():
        assert not Path(rel_path).is_absolute() and ".." not in Path(rel_path).parts
        assert entry["findings"], rel_path
        for finding in entry["findings"]:
            assert finding["confidence"] in {"certain", "likely", "weak"}
            assert finding["algorithm"]


# --- the W1 harvest rules (scripts/harvest_symbols.py) ------------------------


def _load_harvest() -> Any:
    path = REPO_ROOT / "scripts" / "harvest_symbols.py"
    spec = importlib.util.spec_from_file_location("harvest_symbols_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("symbol", "expected"),
    [
        ("EVP_aes_128_cbc", "aes-cbc"),  # key size skipped, mode kept
        ("EVP_des_ede3_cbc", "3des-cbc"),
        ("mbedtls_aes_crypt_xts", "aes-xts"),
        ("EVP_sha512_256", "sha-512/256"),
        ("twofish_ecb_encrypt", "twofish-ecb"),
        ("nettle_serpent_encrypt", "serpent"),
        ("safer_k64_desc", "safer"),  # LibTomCrypt descriptor corroborates
        ("mbedtls_ctr_drbg_seed", "drbg"),  # a seeded DRBG is not the SEED cipher
        ("EVP_seed_cbc", "seed-cbc"),
        ("EVP_aes_128_cbc_hmac_sha256", "aes-cbc"),  # primary algorithm first
    ],
)
def test_symbols_attribute_to_their_primary_algorithm(symbol: str, expected: str) -> None:
    assert _load_harvest().registry_ref_of(symbol) == expected


@pytest.mark.parametrize(
    "symbol",
    [
        "crypto_box_seed_keypair",  # a random seed
        "EVP_CIPHER_get0_description",  # "des" inside a word
        "gnutls_init",
        "dynamic_cast",  # C++ vocabulary, not CAST5
        "eax",  # a register name needs an operation word beside it
        "_internal_helper_aes",  # leading-underscore noise
    ],
)
def test_non_attributions(symbol: str) -> None:
    assert _load_harvest().registry_ref_of(symbol) is None


def test_generated_table_is_well_formed_and_never_holds_a_bare_name() -> None:
    from cbom_binary_scanner._internal.x1.symbols_generated import HARVESTED_SYMBOLS

    harvest = _load_harvest()
    markers = [row[0] for row in HARVESTED_SYMBOLS]
    assert markers == sorted(markers) and len(markers) == len(set(markers))
    for marker, ref, libraries, label in HARVESTED_SYMBOLS:
        assert label in {"confirmed", "documented_not_observed", "observed_undocumented"}
        assert libraries
        assert not harvest._is_bare_name(marker, ref), marker


@pytest.mark.parametrize(
    ("symbol", "library", "expected"),
    [
        ("RSA_padding_add_PKCS1_OAEP", "", "rsa-oaep"),  # the scheme is the finding
        ("wc_RsaPSS_Sign", "", "rsa-pss"),
        ("HMAC_DRBG", "", "drbg"),  # a construction outranks its primitive
        ("omac_init", "", "cmac"),  # LibTomCrypt's name for CMAC
        ("rmd160_desc", "", "ripemd-160"),
        ("mbedtls_des3_crypt_cbc", "", "3des-cbc"),
        ("chacha20poly1305_memory", "", "chacha20-poly1305"),
        ("ecc_sign_hash", "", "ecdsa"),
        ("wc_ecc_shared_secret", "", "ecdh"),
        ("wc_ShaUpdate", "wolfssl", "sha-1"),  # wolfSSL's documented SHA-1 API
        ("wc_Sha256FinalRaw", "wolfssl", "sha-256"),  # digit glued to the next word
        ("kdf_tls1_prf_new", "", "tls-prf"),
        ("PKCS12_key_gen_utf8", "", "pkcs12-kdf"),
        ("crypto_auth_hmacsha256_init", "", "hmac"),
        ("EVP_aes_128_ocb", "", "aes-ocb"),
        ("blake2b_init", "", "blake2b"),
        ("sha3_shake_init", "", "shake"),
        ("Botan::Twofish", "", "twofish"),  # qualified C++ class: not a bare name
    ],
)
def test_per_library_rules(symbol: str, library: str, expected: str) -> None:
    assert _load_harvest().registry_ref_of(symbol, library) == expected


@pytest.mark.parametrize(
    ("symbol", "library"),
    [
        ("DoHandShakeMsgType", ""),  # camelCase "HandShake" is not SHAKE
        ("wc_ShaUpdate", "openssl"),  # the bare-SHA rule is wolfSSL's alone
        ("prf_init", ""),  # a PRF needs a TLS token beside it
        ("PKCS12_parse", ""),  # the container, not the KDF
        ("ecc_make_key", ""),  # neither signing nor agreement
    ],
)
def test_per_library_non_attributions(symbol: str, library: str) -> None:
    assert _load_harvest().registry_ref_of(symbol, library) is None


def test_leave_one_out_merge_keeps_profile_claims_first() -> None:
    """validate_harvest.py must rebuild attribution exactly as compile_x1
    does: a profile's own claim survives any harvested row for the symbol."""
    path = REPO_ROOT / "scripts" / "validate_harvest.py"
    spec = importlib.util.spec_from_file_location("validate_harvest_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    table = module._attribution(
        [
            ("RSA_generate_key_ex", "not-rsa", "openssl", "confirmed"),
            ("nettle_twofish_encrypt", "twofish", "nettle", "observed_undocumented"),
        ]
    )
    assert table["RSA_generate_key_ex"] == "rsa"  # the profile's claim
    assert table["nettle_twofish_encrypt"] == "twofish"
