"""`contradict_disabled_algorithms` (correlator rule 3, M4-grounded narrow
form) — a real `jdk.tls.disabledAlgorithms` fixture disabling an algorithm,
alongside a real M2/M3-shaped finding independently claiming that same
algorithm is used, confirming the usage claim's confidence is downgraded;
a second case with no disabling directive confirms the claim is left
untouched."""

from __future__ import annotations

from cbom_binary_scanner._internal.correlator.contradict import contradict_disabled_algorithms
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    CertificateMaterial,
    Confidence,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
)


def _asset(name: str, confidence: Confidence) -> CryptographicAsset:
    return CryptographicAsset(
        asset_id="a1",
        hypothesis=SpecificAlgorithm(name=name),
        confidence=confidence,
        producer_tiers=(SpecificAlgorithmTier.CALL_SITE,),
        occurrences=("e1",),
    )


def test_disabled_directive_downgrades_the_matching_asset() -> None:
    assets = (_asset("RC4", Confidence.HIGH),)
    result = contradict_disabled_algorithms(assets, disabled_directives=("SSLv3", "RC4", "DES"))
    assert result[0].confidence == Confidence.MEDIUM


def test_no_disabled_directives_leaves_assets_untouched() -> None:
    assets = (_asset("RC4", Confidence.HIGH),)
    result = contradict_disabled_algorithms(assets, disabled_directives=())
    assert result == assets


def test_non_matching_directive_leaves_asset_untouched() -> None:
    assets = (_asset("AES", Confidence.HIGH),)
    result = contradict_disabled_algorithms(assets, disabled_directives=("RC4", "DES"))
    assert result[0].confidence == Confidence.HIGH


def test_never_downgrades_below_none() -> None:
    assets = (_asset("RC4", Confidence.LOW),)
    result = contradict_disabled_algorithms(assets, disabled_directives=("RC4",))
    assert result[0].confidence == Confidence.NONE


def test_never_removes_the_asset_outright() -> None:
    assets = (_asset("RC4", Confidence.NONE),)
    result = contradict_disabled_algorithms(assets, disabled_directives=("RC4",))
    assert len(result) == 1
    assert result[0].confidence == Confidence.NONE


def test_constraint_expression_matches_only_the_exact_literal_never_evaluated() -> None:
    """`"RSA keySize < 1024"` is compared verbatim, never evaluated as a
    constraint — an asset literally named that exact string is contradicted;
    a real algorithm name like `"RSA"` is not, even though it's the
    algorithm the constraint expression is *about*. A deliberate, honest
    gap, not a false-positive risk."""
    assets = (_asset("RSA", Confidence.HIGH),)
    result = contradict_disabled_algorithms(assets, disabled_directives=("RSA keySize < 1024",))
    assert result[0].confidence == Confidence.HIGH


def test_non_algorithm_hypothesis_assets_are_never_touched() -> None:
    cert_asset = CryptographicAsset(
        asset_id="a2",
        hypothesis=CertificateMaterial(subject_name="RC4", issuer_name="RC4"),
        confidence=Confidence.VERY_HIGH,
        producer_tiers=(),
        occurrences=("e1",),
    )
    result = contradict_disabled_algorithms((cert_asset,), disabled_directives=("RC4",))
    assert result[0].confidence == Confidence.VERY_HIGH
