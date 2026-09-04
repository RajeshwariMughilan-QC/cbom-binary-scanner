"""oid_to_der is checked against the exact DER byte sequences already cited
in cbom-scanner-development-context.md §7.4 — independent, pre-existing
values from a different context, not re-derived here."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.x1.oid import oid_to_der

_KNOWN_GOOD_VECTORS = {
    "1.2.840.113549.1.1.1": "06092a864886f70d010101",  # rsaEncryption
    "1.2.840.10045.2.1": "06072a8648ce3d0201",  # id-ecPublicKey
    "1.2.840.10045.3.1.7": "06082a8648ce3d030107",  # prime256v1
    "1.3.132.0.34": "06052b81040022",  # secp384r1
    "1.3.101.112": "06032b6570",  # Ed25519
}


@pytest.mark.parametrize(("dotted", "expected_hex"), _KNOWN_GOOD_VECTORS.items())
def test_matches_known_good_der_encoding(dotted: str, expected_hex: str) -> None:
    assert oid_to_der(dotted).hex() == expected_hex


def test_rejects_single_arc_oid() -> None:
    with pytest.raises(ValueError, match="at least two arcs"):
        oid_to_der("1")


def test_tag_byte_is_always_06() -> None:
    for dotted in _KNOWN_GOOD_VECTORS:
        assert oid_to_der(dotted)[0] == 0x06


def test_length_byte_matches_content_length() -> None:
    for dotted in _KNOWN_GOOD_VECTORS:
        der = oid_to_der(dotted)
        assert der[1] == len(der) - 2
