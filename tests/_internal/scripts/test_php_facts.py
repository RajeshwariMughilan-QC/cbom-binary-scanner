"""The PHP facts walker (dossier 0034)."""

from __future__ import annotations

from typing import Any

from cbom_binary_scanner._internal.scripts.php_facts import php_facts


def _facts(source: str) -> list[Any]:
    facts: list[Any] = php_facts(source.encode(), "a.php").facts
    return facts


def test_classes_resolve_through_namespace_and_use() -> None:
    facts = _facts(
        r"""<?php
        namespace App\Crypto;
        use phpseclib3\Crypt\RSA;
        use phpseclib3\Crypt\AES as Cipher;
        $k = RSA::createKey(2048);
        $k->withPadding(RSA::ENCRYPTION_OAEP);
        new Cipher('gcm');
        new Local();
        \openssl_digest("x", "sha256");
        """
    )
    assert [f["callee"] for f in facts] == [
        r"phpseclib3\Crypt\RSA::createKey",
        r"phpseclib3\Crypt\RSA::createKey->withPadding",
        r"phpseclib3\Crypt\AES::__construct",
        r"App\Crypto\Local::__construct",
        "openssl_digest",
    ]
    assert facts[1]["receiver"] == facts[0]["site"]
    assert facts[1]["args"] == [[{"name": r"phpseclib3\Crypt\RSA::ENCRYPTION_OAEP"}]]


def test_constants_and_variables_fold_only_where_certain() -> None:
    facts = _facts(
        """<?php
        const A = "aes-" . 128 . "-cbc";
        define("BITS", 1024 * 2);
        function f($param) {
            $once = "sha384";
            $twice = 1; $twice = 2;
            openssl_x(A, BITS, $once, $twice, $param, UNKNOWN_CONSTANT);
        }
        """
    )
    assert facts[0]["args"] == [
        [{"str": "aes-128-cbc"}], [{"int": 2048}], [{"str": "sha384"}], [], [],
        [{"name": "UNKNOWN_CONSTANT"}],
    ]  # fmt: skip


def test_arrays_and_named_arguments() -> None:
    (fact,) = _facts(
        """<?php
        openssl_pkey_new(["private_key_bits" => 4096, "x" => ["y" => "z"]]);
        """
    )
    assert fact["kwargs"] == {"1.private_key_bits": [{"int": 4096}], "1.x.y": [{"str": "z"}]}
    (named,) = _facts('<?php hash(algo: "sha256", data: $d);')
    assert named["args"] == [] and named["kwargs"]["algo"] == [{"str": "sha256"}]


def test_interpolated_strings_are_not_literals() -> None:
    (fact,) = _facts('<?php hash("sha$n", $d); ')
    assert fact["args"][0] == []
