"""Tests for asset identity across spellings (`collapse.asset_key`) and component folding."""

from __future__ import annotations

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
from cbom_binary_scanner._internal.correlator.components import fold_components
from cbom_binary_scanner._internal.evidence import (
    CryptoParameters,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    hypothesis_name,
)

_N2 = SpecificAlgorithmTier.N2_METADATA
_N3 = SpecificAlgorithmTier.N3_CONSTANTS


def _evidence(
    evidence_id: str, name: str, tier: SpecificAlgorithmTier, mode: str | None = None
) -> EvidenceRecord:
    return build_algorithm_evidence(
        evidence_id=evidence_id,
        artifact_path="app",
        containment_chain=(),
        location=Location(),
        algorithm=SpecificAlgorithm(name=name),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=tier,
        confidence=score(tier, 0),
        parameters=CryptoParameters(mode=mode),
    )


def _names(evidence: tuple[EvidenceRecord, ...]) -> list[str]:
    return [hypothesis_name(a.hypothesis) for a in fold_components(collapse_occurrences(evidence))]


def test_two_spellings_of_one_algorithm_are_one_asset() -> None:
    """`sha-512/224` (Go) and `sha-512-224` (constant scan) are one asset."""
    assets = collapse_occurrences(
        (_evidence("e1", "sha-512/224", _N2), _evidence("e2", "sha-512-224", _N3))
    )

    assert len(assets) == 1
    assert set(assets[0].occurrences) == {"e1", "e2"}
    assert set(assets[0].producer_tiers) == {_N2, _N3}  # corroborated, not duplicated


def test_two_modes_of_one_cipher_are_two_assets() -> None:
    """AES-GCM and AES-CBC stay separate (CycloneDX has one mode per component)."""
    assets = collapse_occurrences(
        (_evidence("e1", "aes", _N2, mode="gcm"), _evidence("e2", "AES", _N2, mode="CBC"))
    )

    assert sorted(a.mode or "" for a in assets) == ["cbc", "gcm"]


def test_a_component_folds_into_the_algorithm_it_belongs_to() -> None:
    names = _names((_evidence("e1", "sha-256", _N2), _evidence("e2", "sha256-compression", _N3)))

    assert names == ["sha-256"]


def test_a_component_folds_into_every_member_present() -> None:
    folded = fold_components(
        collapse_occurrences(
            (
                _evidence("e1", "sha-224", _N2),
                _evidence("e2", "sha-256", _N2),
                _evidence("e3", "sha256-compression", _N3),
            )
        )
    )

    assert [hypothesis_name(a.hypothesis) for a in folded] == ["sha-224", "sha-256"]
    assert all("e3" in a.occurrences for a in folded)


def test_a_component_alone_stands_as_the_coarser_claim() -> None:
    assert _names((_evidence("e1", "sha256-compression", _N3),)) == ["sha256-compression"]
    assert _names((_evidence("e1", "salsa20-family", _N3),)) == ["salsa20-family"]


def test_the_salsa20_constant_folds_into_chacha20_poly1305() -> None:
    names = _names(
        (_evidence("e1", "chacha20-poly1305", _N2), _evidence("e2", "salsa20-family", _N3))
    )

    assert names == ["chacha20-poly1305"]


def test_a_component_does_not_fold_into_an_unrelated_algorithm() -> None:
    names = _names((_evidence("e1", "sha-512", _N2), _evidence("e2", "sha256-compression", _N3)))

    assert names == ["sha-512", "sha256-compression"]
