"""W2 (dossier 0011): every name the scanner can emit reaches a quantum-risk
verdict with a cited source, and the verdicts that matter are the right ones."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.cbom.pqc_classifier import classify
from cbom_binary_scanner._internal.x1 import compiled
from cbom_binary_scanner._internal.x1.curves_generated import CURVES_BY_NAME
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.symbols_generated import HARVESTED_SYMBOLS
from cbom_binary_scanner._internal.x1.vocabulary_generated import VOCABULARY


def _emittable() -> set[str]:
    names = {p.registry_ref for p in ALL_PROFILES + compiled.CURVE_SCAN_PROFILES}
    names.update(a.registry_ref for a in compiled.OID_SCAN_INDEX.values())
    names.update(ref for _token, ref, _how, _src in VOCABULARY)
    names.update(row[1] for row in HARVESTED_SYMBOLS)
    names.update(CURVES_BY_NAME)
    return names


def test_every_emittable_name_has_a_cited_verdict() -> None:
    missing = sorted(n for n in _emittable() if classify(n).source is None)
    assert missing == []


@pytest.mark.parametrize(
    ("name", "quantum"),
    [
        ("SHA256withRSA", 0),  # the part a quantum computer breaks carries the verdict
        ("ecdsa-with-SHA384", 0),
        ("brainpoolP256r1", 0),
        ("gostr3410-2001-cryptopro-a-paramset", 0),
        ("aes-256-gcm", 5),
        ("hashml-dsa-65", 3),
    ],
)
def test_decomposed_verdicts(name: str, quantum: int) -> None:
    assert classify(name).nist_quantum_security_level == quantum


@pytest.mark.parametrize(
    ("curve", "strength"),
    [("P-192", 80), ("P-224", 112), ("brainpoolP256r1", 128), ("P-384", 192), ("P-521", 256)],
)
def test_curve_strength_comes_from_sp800_57_table_2(curve: str, strength: int) -> None:
    verdict = classify(curve)
    assert verdict.classical_security_level == strength
    assert "SP 800-57" in (verdict.source or "")


def test_unassessed_symmetric_algorithms_get_no_invented_numbers() -> None:
    for name in ("twofish", "serpent", "kuznyechik", "blake3"):
        verdict = classify(name)
        assert verdict.source is not None
        assert verdict.classical_security_level is None
        assert verdict.nist_quantum_security_level is None


def test_a_protocol_is_not_classified_as_an_algorithm() -> None:
    assert "not an algorithm" in (classify("tls").source or "")


def test_an_unknown_name_stays_unclassified() -> None:
    assert classify("definitely-not-crypto").source is None
