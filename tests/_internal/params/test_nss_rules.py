"""The NSS parameter rules (dossier 0030): number tables generated from five NSS releases'
headers, the name parser, and the rules on the KB's decision points.

No Ghidra here: facts are written in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/cparams, n* programs) measures the engine on real binaries.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.c_api import is_c_crypto_api
from cbom_binary_scanner._internal.params.nss_decode import document
from cbom_binary_scanner._internal.params.rules import load_rules

REPO = Path(__file__).resolve().parents[3]
CKM_AES_KEY_GEN, CKM_AES_GCM, CKM_AES_CBC_PAD = 0x1080, 0x1087, 0x1085
CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_EC_KEY_PAIR_GEN = 0x0, 0x1040


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def generator() -> Any:
    return _script("generate_c_param_rules_nss")


def _int(n: int) -> list[dict[str, object]]:
    return [{"int": n}]


_ = [{"sym": "x"}]


def _fields(callee: str, *args: list[dict[str, object]]) -> dict[str, set[object]]:
    fact = {"caller": "f", "callee": callee, "address": "1", "args": list(args)}
    out: dict[str, set[object]] = {}
    for f in apply_rules([fact], load_rules("c")):
        out.setdefault(f.field, set()).update(f.values)
    return out


def test_generated_files_are_current(generator: Any) -> None:
    assert generator.main(["--check"]) == 0


@pytest.mark.parametrize(
    ("name", "entry"),
    [
        ("CKM_AES_GCM", {"algorithm": "AES", "mode": "GCM"}),
        ("CKM_AES_CBC_PAD", {"algorithm": "AES", "mode": "CBC", "padding": "PKCS7"}),
        ("CKM_DES3_CBC", {"algorithm": "3DES", "mode": "CBC"}),
        ("CKM_AES_KEY_GEN", {"algorithm": "AES", "keygen": "1"}),
        ("CKM_SHA256_HMAC", {"algorithm": "HMAC", "hash_algorithm": "SHA-256"}),
        ("CKM_SHA384_RSA_PKCS_PSS",
         {"algorithm": "RSA", "hash_algorithm": "SHA-384", "padding": "PSS"}),
        ("CKM_ECDSA_SHA256", {"algorithm": "ECDSA", "hash_algorithm": "SHA-256"}),
        ("CKM_RSA_PKCS_OAEP", {"algorithm": "RSA", "padding": "OAEP"}),
        ("CKM_NSS_CHACHA20_POLY1305", {"algorithm": "ChaCha20-Poly1305"}),
        ("CKM_SHA3_256", {"algorithm": "SHA3-256", "digest": "1"}),
        ("CKM_NSS_KYBER_KEY_PAIR_GEN", {"algorithm": "Kyber", "keygen": "1"}),
        ("CKM_EC_MONTGOMERY_KEY_PAIR_GEN", None),  # X25519 or X448: not guessed
        ("CKM_NETSCAPE_PBE_SHA1_DES_CBC", None),
    ],
)  # fmt: skip
def test_mechanism_names(generator: Any, name: str, entry: dict[str, str] | None) -> None:
    assert generator.ckm(name) == entry


@pytest.mark.parametrize(
    ("name", "entry"),
    [
        ("SEC_OID_SHA256", {"algorithm": "SHA-256", "digest": "1"}),
        ("SEC_OID_PKCS1_SHA512_WITH_RSA_ENCRYPTION",
         {"algorithm": "RSA", "hash_algorithm": "SHA-512", "padding": "PKCS1v15"}),
        ("SEC_OID_ANSIX962_ECDSA_SHA384_SIGNATURE",
         {"algorithm": "ECDSA", "hash_algorithm": "SHA-384"}),
        ("SEC_OID_HMAC_SHA256", {"algorithm": "HMAC", "hash_algorithm": "SHA-256"}),
        ("SEC_OID_AES_256_CBC", {"algorithm": "AES-256-CBC"}),
        ("SEC_OID_ML_DSA_65", {"algorithm": "ML-DSA-65"}),
        ("SEC_OID_SECG_EC_SECP384R1", {"curve": "P-384"}),
        ("SEC_OID_X509_KEY_USAGE", None),
    ],
)  # fmt: skip
def test_oid_names(generator: Any, name: str, entry: dict[str, str] | None) -> None:
    assert generator.oid(name) == entry


def test_numbers_are_read_and_stable() -> None:
    """One number per name across NSS 3.28 - 3.133 (CKM_TLS12_MAC, which moved, is left out)."""
    doc = document()
    assert doc["ckm"][str(CKM_AES_GCM)] == {"algorithm": "AES", "mode": "GCM"}
    assert doc["hash_type"]["4"] == "SHA-256"
    assert doc["suite"][str(0x1301)] == "TLS_AES_128_GCM_SHA256"
    assert doc["suite"][str(0x002F)] == "TLS_RSA_WITH_AES_128_CBC_SHA"  # SSL_ spelled TLS_
    assert doc["version"][str(0x0304)] == "TLS 1.3"
    assert len(doc["releases"]) == 5


def test_symmetric_key_generation_and_contexts() -> None:
    keygen = _fields("PK11_KeyGen", _, _int(CKM_AES_KEY_GEN), _, _int(32), _)
    assert (keygen["algorithm"], keygen["key_size"]) == ({"AES"}, {32})
    ctx = _fields("PK11_CreateContextBySymKey", _int(CKM_AES_CBC_PAD), _, _, _)
    assert (ctx["algorithm"], ctx["mode"], ctx["padding"]) == ({"AES"}, {"CBC"}, {"PKCS7"})


def test_rsa_key_pair_size_from_the_params_struct() -> None:
    params = [{"mem": [[0, 4, 3072], [8, 8, 65537]], "ptr": 8}]
    rsa = _fields("PK11_GenerateKeyPair", _, _int(CKM_RSA_PKCS_KEY_PAIR_GEN), params, _, _, _, _)
    assert (rsa["algorithm"], rsa["key_size"]) == ({"RSA"}, {3072})
    # An EC key pair's params are DER: the first word is not a size, and is not read as one.
    ec = _fields("PK11_GenerateKeyPair", _, _int(CKM_EC_KEY_PAIR_GEN), params, _, _, _, _)
    assert ec["algorithm"] == {"EC"} and "key_size" not in ec


def test_signatures_digests_and_pbe() -> None:
    sign = _fields("SGN_NewContext", _int(194), _)  # SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION
    assert sign["hash_algorithm"] == {"SHA-256"} and sign["padding"] == {"PKCS1v15"}
    assert _fields("HASH_Create", _int(4))["algorithm"] == {"SHA-256"}
    assert _fields("PK11_CreateDigestContext", _int(191))["algorithm"] == {"SHA-256"}
    hmac_sha256 = next(
        int(n) for n, e in document()["oid"].items()
        if e == {"algorithm": "HMAC", "hash_algorithm": "SHA-256"}
    )  # fmt: skip
    pbe = _fields("PK11_CreatePBEV2AlgorithmID", _int(291), _int(188), _int(hmac_sha256),
                  _int(32), _int(600000), _)  # fmt: skip
    assert pbe["algorithm"] == {"PBKDF2"}
    assert (pbe["hash_algorithm"], pbe["iterations"], pbe["key_size"]) == (
        {"SHA-256"}, {600000}, {32})  # fmt: skip


def test_tls_settings() -> None:
    vrange = [{"mem": [[0, 2, 0x0303], [2, 2, 0x0304]], "ptr": 8}]
    assert _fields("SSL_VersionRangeSet", _, vrange)["tls_versions"] == {"TLS 1.2, TLS 1.3"}
    on = _fields("SSL_CipherPrefSet", _, _int(0x1301), _int(1))
    assert on["cipher_suites"] == {"TLS_AES_128_GCM_SHA256"}
    off = _fields("SSL_CipherPrefSet", _, _int(0x1301), _int(0))
    assert "cipher_suites" not in off  # disabling a suite is not a suite in use
    assert _fields("SSL_OptionSet", _, _int(8), _int(1))["tls_versions"] == {"SSL 3.0"}
    assert "tls_versions" not in _fields("SSL_OptionSet", _, _int(8), _int(0))


def test_decision_points_are_watched() -> None:
    for name in document()["nss_decisions"]:
        assert load_rules("c").for_symbol(name), name
    assert is_c_crypto_api("PK11_KeyGen")
