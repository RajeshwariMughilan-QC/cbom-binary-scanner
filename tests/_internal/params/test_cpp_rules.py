# ruff: noqa: E501 -- C++ prototypes as Ghidra prints them, verbatim
"""C++ call-site parameters (dossier 0031): qualified names, the Itanium word layout, Botan's
algorithm-name grammar, Qt's enums, and the generated rules.

Facts are written in the shape CryptoFacts.java emits for C++ (`qname`, `sig`, machine words in
`args`), as measured on a Botan 3.6.1 probe (x86-64 gcc and aarch64 clang). The corpus run
(crypto-bench/studies/cparams, p* programs) measures the engine on real binaries.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.botan_decode import parse
from cbom_binary_scanner._internal.params.c_api import is_c_crypto_api, normalise
from cbom_binary_scanner._internal.params.cpp_abi import cpp_arguments, itanium_qualified
from cbom_binary_scanner._internal.params.report import _c_names
from cbom_binary_scanner._internal.params.rules import load_rules

REPO = Path(__file__).resolve().parents[3]
CREATE_SIG = (
    "undefined create(basic_string_view param_1, Cipher_Dir param_2, basic_string_view param_3)"
)


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _fields(*facts: dict[str, object]) -> dict[str, set[object]]:
    out: dict[str, set[object]] = {}
    for f in apply_rules([_c_names(x) for x in facts], load_rules("c")):
        out.setdefault(f.field, set()).update(f.values)
    return out


def _fact(qname: str, sig: str, *args: list[dict[str, object]]) -> dict[str, object]:
    return {"caller": "main", "callee": qname.rsplit("::", 1)[-1], "qname": qname, "sig": sig,
            "address": "1", "args": list(args)}  # fmt: skip


def test_generated_files_are_current() -> None:
    assert _script("generate_cpp_param_rules_botan").main(["--check"]) == 0
    assert _script("generate_cpp_param_rules_qt").main(["--check"]) == 0  # 0 without the headers


@pytest.mark.parametrize(
    ("mangled", "qualified"),
    [
        ("_ZN5Botan11Cipher_Mode6createESt17basic_string_viewIcSt11char_traitsIcEENS_10Cipher_DirES4_",
         "Botan::Cipher_Mode::create"),
        ("_ZN5Botan14RSA_PrivateKeyC1ERNS_21RandomNumberGeneratorEmm",
         "Botan::RSA_PrivateKey::RSA_PrivateKey"),
        ("_ZN5Botan14RSA_PrivateKeyD2Ev", "Botan::RSA_PrivateKey::~RSA_PrivateKey"),
        ("_ZNK5Botan13RSA_PublicKey10key_lengthEv", "Botan::RSA_PublicKey::key_length"),
        ("_ZN5Botan6detail3fooIiEEvv", None),  # a template: not followed, not guessed
        ("EVP_sha256", None),
    ],
)  # fmt: skip
def test_itanium_names(mangled: str, qualified: str | None) -> None:
    assert itanium_qualified(mangled) == qualified


def test_imports_are_recognised_by_their_mangled_names() -> None:
    mangled = (
        "_ZN5Botan12HashFunction15create_or_throwESt17basic_string_viewIcSt11char_traitsIcEES3_"
    )
    assert normalise(mangled) == "Botan::HashFunction::create_or_throw"
    assert is_c_crypto_api("Botan::Cipher_Mode::create")
    assert normalise("EVP_sha256@OPENSSL_3.0.0") == "EVP_sha256"  # C unchanged


def test_words_regroup_into_parameters() -> None:
    """x86-64 and aarch64 both list the hidden result pointer first (measured); a string_view
    is (length, data)."""
    fact = _fact("Botan::Cipher_Mode::create", CREATE_SIG, [], [{"int": 11}],
                 [{"int": 1}, {"str": "AES-256/GCM"}], [{"int": 0}], [{"int": 0}], [{"data": "00"}])  # fmt: skip
    out = cpp_arguments(fact)
    assert out["callee"] == "Botan::Cipher_Mode::create"
    assert out["args"][0] == [{"int": 1}, {"str": "AES-256/GCM"}, {"len": 11}]
    assert out["args"][1] == [{"int": 0}]


def test_a_word_count_that_does_not_fit_reads_nothing() -> None:
    fact = _fact("Botan::Cipher_Mode::create", CREATE_SIG, [], [{"str": "AES-256/GCM"}])
    assert cpp_arguments(fact)["args"] == [[], [], []]
    assert "algorithm" not in _fields(fact)


@pytest.mark.parametrize(
    ("name", "fields"),
    [
        ("AES-256/GCM", {"algorithm": "AES", "key_size": "256", "mode": "GCM"}),
        ("AES-128/CBC/PKCS7", {"algorithm": "AES", "key_size": "128", "mode": "CBC", "padding": "PKCS7"}),
        ("HMAC(SHA-384)", {"algorithm": "HMAC", "hash_algorithm": "SHA-384"}),
        ("PBKDF2(HMAC(SHA-512))", {"algorithm": "PBKDF2", "hash_algorithm": "SHA-512"}),
        ("SHA-3(256)", {"algorithm": "SHA3-256"}),
        ("EMSA4(SHA-256)", {"padding": "PSS", "hash_algorithm": "SHA-256"}),
        ("OAEP(SHA-256)", {"padding": "OAEP", "hash_algorithm": "SHA-256"}),
        ("secp384r1", {"curve": "P-384"}),
        ("CTR(AES-128)", {"algorithm": "AES", "key_size": "128", "mode": "CTR"}),
        ("not a botan name", {}),
    ],
)  # fmt: skip
def test_botan_names(name: str, fields: dict[str, str]) -> None:
    assert parse(name) == fields


def test_botan_factories_and_keys() -> None:
    mode = _fact("Botan::Cipher_Mode::create", CREATE_SIG, [], [{"int": 11}],
                 [{"str": "AES-256/GCM"}], [{"int": 0}], [{"int": 0}], [{"data": "00"}])  # fmt: skip
    fields = _fields(mode)
    assert (fields["algorithm"], fields["mode"], fields["key_size"]) == ({"AES"}, {"GCM"}, {256})
    rsa = _fact("Botan::RSA_PrivateKey::RSA_PrivateKey",
                "undefined RSA_PrivateKey(RSA_PrivateKey * this, RandomNumberGenerator * param_1, ulong param_2, ulong param_3)",
                [], [], [{"int": 3072}], [{"int": 65537}])  # fmt: skip
    assert _fields(rsa)["key_size"] == {3072}
    signer = _fact("Botan::PK_Signer::PK_Signer",
                   "undefined PK_Signer(PK_Signer * this, Private_Key * param_1, RandomNumberGenerator * param_2, basic_string_view param_3, Signature_Format param_4, basic_string_view param_5)",
                   [], [], [], [{"int": 14}], [{"str": "PSS(SHA-256)"}], [{"int": 0}], [{"int": 0}], [])  # fmt: skip
    sf = _fields(signer)
    assert (sf["padding"], sf["hash_algorithm"]) == ({"PSS"}, {"SHA-256"})


def test_an_overload_with_another_parameter_count_is_not_read() -> None:
    """RSA_PrivateKey(AlgorithmIdentifier const&, std::span<const uint8_t>) loads a key: the rule
    is for (rng, bits, exponent) only (arity 3)."""
    load = _fact("Botan::RSA_PrivateKey::RSA_PrivateKey",
                 "undefined RSA_PrivateKey(RSA_PrivateKey * this, AlgorithmIdentifier * param_1, span param_2)",
                 [], [{"int": 7}], [{"int": 2048}])  # fmt: skip
    assert "key_size" not in _fields(load)


def test_qt_enums() -> None:
    digest = _fact("QCryptographicHash::hash", "undefined hash(QByteArrayView param_1, Algorithm param_2)",
                   [], [{"int": 5}], [{"int": 9}], [{"int": 12}])  # fmt: skip
    assert _fields(digest)["algorithm"] == {"SHA3-256"}  # 12 is RealSha3_256, not Keccak
    tls = _fact("QSslSocket::setProtocol", "undefined setProtocol(QSslSocket * this, SslProtocol param_1)",
                [], [{"int": 7}])  # fmt: skip
    assert _fields(tls)["tls_versions"] == {"TLS 1.2, TLS 1.3"}
    pbkdf2 = _fact("QPasswordDigestor::deriveKeyPbkdf2",
                   "undefined deriveKeyPbkdf2(Algorithm param_1, QByteArray * param_2, QByteArray * param_3, int param_4, ulong param_5)",
                   [], [{"int": 4}], [], [], [{"int": 100000}], [{"int": 32}])  # fmt: skip
    f = _fields(pbkdf2)
    assert (f["hash_algorithm"], f["iterations"], f["output_size"]) == ({"SHA-256"}, {100000}, {32})
    assert not is_c_crypto_api("QSslSocket::setPeerVerifyMode")  # explained: not a parameter


def test_a_constructor_with_fewer_words_reads_the_parameters_inside_them() -> None:
    """Ghidra sometimes lists a constructor's inputs by its prototype (a string_view counted once):
    the words are then the first ones in order; a parameter wholly inside them is read."""
    verifier = _fact(
        "Botan::PK_Verifier::PK_Verifier",
        "undefined PK_Verifier(PK_Verifier * this, Public_Key * param_1, basic_string_view param_2, Signature_Format param_3, basic_string_view param_4)",
        [], [], [{"int": 12}], [{"str": "PSS(SHA-256)"}], [{"int": 0}],
    )  # fmt: skip
    assert _fields(verifier)["padding"] == {"PSS"}
    out = cpp_arguments(verifier)
    assert out["args"][3] == []  # the provider string_view lies beyond the listed words


def test_public_key_algorithm_names() -> None:
    keys = _fact(
        "Botan::create_private_key",
        "undefined create_private_key(basic_string_view param_1, RandomNumberGenerator * param_2, basic_string_view param_3, basic_string_view param_4)",
        [], [{"int": 5}], [{"str": "ECDSA"}], [], [{"int": 9}], [{"str": "secp384r1"}], [{"int": 0}], [{"data": "00"}],
    )  # fmt: skip
    f = _fields(keys)
    assert (f["algorithm"], f["curve"]) == ({"ECDSA"}, {"P-384"})
