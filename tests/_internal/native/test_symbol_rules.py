"""`native/symbol_rules.py`: attribution of a symbol name to an algorithm, as
the harvest and (from W1b P3) scan-time attribution both use it.

The W1 behaviour is pinned in tests/scripts/test_reference_recall.py through
the harvest script; these cover what the generated vocabulary added."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.native.symbol_rules import registry_ref_of


@pytest.mark.parametrize(
    ("symbol", "expected"),
    [
        ("threefish_256_encrypt", "threefish"),  # BouncyCastle-registered, no CycloneDX family
        ("dstu7624_encrypt", "dstu7624"),
        ("gost28147_encrypt", "gost89"),  # joined by OID to the scanner's OID name
        ("zuc128_init", "zuc128"),
        ("hqc_keypair", "hqc"),  # liboqs; a KEM operation corroborates
        ("noekeon_setup", "noekeon"),
        ("EVP_aes_128_cbc", "aes-cbc"),  # W1 names unchanged
        ("chacha20poly1305_memory", "chacha20-poly1305"),
    ],
)
def test_vocabulary_names_algorithms_no_hand_list_held(symbol: str, expected: str) -> None:
    assert registry_ref_of(symbol) == expected


@pytest.mark.parametrize(
    "symbol",
    [
        "RabbitHole",  # `rabbit` is a stream cipher and a word
        "tea_party",  # `tea` likewise
        "composite_widget",  # BouncyCastle's composite signatures, and a word
    ],
)
def test_a_new_word_without_a_digit_needs_an_operation_beside_it(symbol: str) -> None:
    assert registry_ref_of(symbol) is None
