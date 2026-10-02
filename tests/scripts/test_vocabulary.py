"""The generated algorithm vocabulary (W1b P1): every token is sourced, tied to
an algorithm by evidence rather than resemblance, and free of the composite and
ambiguous entries that would cost precision once rules run at scan time."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.vocabulary_generated import VOCABULARY

_BY_TOKEN = {token: (ref, how, sources) for token, ref, how, sources in VOCABULARY}
_PROFILE_REFS = {p.registry_ref for p in ALL_PROFILES}


def test_every_token_is_sourced_and_resolved_by_a_known_rule() -> None:
    assert len(VOCABULARY) > 300
    for token, ref, how, sources in VOCABULARY:
        assert how in {"profile", "oid", "cyclonedx", "alias", "standalone"}, token
        assert sources, token
        assert token == token.lower() and token.isalnum(), token
        if how == "profile":
            assert ref in _PROFILE_REFS, token
        if how == "oid":
            assert "oid" in sources, token


@pytest.mark.parametrize(
    ("token", "ref"),
    [
        ("mlkem768", "ml-kem-768"),  # a profile name
        ("arcfour", "rc4"),  # a BouncyCastle alias of a resolved name
        ("gost28147", "gost89"),  # joined by OID to what the scanner already reports
        ("twofish", "twofish"),  # a CycloneDX family head
        ("threefish", "threefish"),  # registered by BouncyCastle, in no family
        ("hqc", "hqc"),  # liboqs
        ("slhdsasha2128s", "slh-dsa-sha2-128s"),  # every alternation group expanded
    ],
)
def test_names_resolve_to_algorithms_by_evidence(token: str, ref: str) -> None:
    assert _BY_TOKEN[token][0] == ref


def test_resemblance_is_never_evidence() -> None:
    # `desede` begins with `des` but is 3DES; prefix matching once made it DES.
    assert _BY_TOKEN["desede"][0] != "des"
    assert _BY_TOKEN["tdea"][0] == _BY_TOKEN["desede"][0]


@pytest.mark.parametrize("token", ["aescmac", "desedemac64", "blake2b160hmac"])
def test_composites_are_not_vocabulary(token: str) -> None:
    assert token not in _BY_TOKEN


def test_an_alias_that_prefixes_other_algorithms_is_dropped() -> None:
    # BouncyCastle aliases SHA to SHA-1; as a token it would claim sha + 256.
    assert "sha" not in _BY_TOKEN
