"""The Ruby facts walker (dossier 0034)."""

from __future__ import annotations

from typing import Any

from cbom_binary_scanner._internal.scripts.ruby_facts import ruby_facts


def _facts(source: str) -> list[Any]:
    facts: list[Any] = ruby_facts(source.encode(), "a.rb").facts
    return facts


SOURCE = """module App
  class Box
    BITS = 1024 * 2
    def go(param)
      k = OpenSSL::PKey::RSA.new(BITS)
      k.public_encrypt(param, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
      c = OpenSSL::Cipher.new("aes-" + "128-cbc")
      c.iv_len = 12
      OpenSSL::KDF.scrypt(pw, salt: s, N: 2**14, r: 8, p: 1, length: 64)
      OpenSSL::Digest.new("SHA#{n}")
      x = 1; x = 2
      Foo.bar(x, nil, true)
    end
  end
end
"""


def test_callers_and_receivers_follow_the_source() -> None:
    facts = _facts(SOURCE)
    assert [(f["caller"], f["callee"], f["line"]) for f in facts] == [
        ("App::Box#go", "OpenSSL::PKey::RSA.new", 5),
        ("App::Box#go", "OpenSSL::PKey::RSA.new#public_encrypt", 6),
        ("App::Box#go", "OpenSSL::Cipher.new", 7),
        ("App::Box#go", "OpenSSL::Cipher.new#iv_len=", 8),
        ("App::Box#go", "OpenSSL::KDF.scrypt", 9),
        ("App::Box#go", "OpenSSL::Digest.new", 10),
        ("App::Box#go", "Foo.bar", 12),
    ]
    assert facts[1]["receiver"] == facts[0]["site"]
    assert facts[3]["receiver"] == facts[2]["site"]


def test_a_setter_is_a_store_of_its_value() -> None:
    store = _facts(SOURCE)[3]
    assert store["kind"] == "store" and store["args"] == [[{"int": 12}]]


def test_constants_fold_and_names_stay_names() -> None:
    facts = _facts(SOURCE)
    assert facts[0]["args"] == [[{"int": 2048}]]
    assert facts[1]["args"] == [[], [{"name": "OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING"}]]
    assert facts[2]["args"] == [[{"str": "aes-128-cbc"}]]


def test_keyword_arguments_and_arithmetic() -> None:
    kdf = _facts(SOURCE)[4]
    assert kdf["kwargs"] == {
        "salt": [], "N": [{"int": 16384}], "r": [{"int": 8}], "p": [{"int": 1}],
        "length": [{"int": 64}],
    }  # fmt: skip


def test_interpolation_and_reassigned_locals_are_not_literals() -> None:
    facts = _facts(SOURCE)
    assert facts[5]["args"] == [[]]
    assert facts[6]["args"] == [[], [{"none": True}], [{"bool": True}]]


def test_symbols_are_kept_as_symbols() -> None:
    (fact,) = _facts("OpenSSL::KDF.x(:TLS1_2)\n")
    assert fact["args"] == [[{"symbol": "TLS1_2"}]]
