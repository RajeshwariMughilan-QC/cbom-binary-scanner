"""Tests for `collapse.py` (rules 5 + 2). Uses `build_algorithm_evidence`/
`build_family_evidence` to construct real, type-correct `EvidenceRecord`s —
the same construction path every producer module uses — rather than
hand-rolling `EvidenceRecord` directly.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
from cbom_binary_scanner._internal.evidence import (
    AlgorithmFamily,
    CertificateMaterial,
    Confidence,
    EvidenceRecord,
    EvidenceType,
    FamilyOnlyTier,
    Location,
    MaterialTier,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    build_certificate_evidence,
    build_family_evidence,
    hypothesis_name,
)

_LOCATION = Location()


def _algo_evidence(evidence_id: str, name: str, tier: SpecificAlgorithmTier) -> EvidenceRecord:
    return build_algorithm_evidence(
        evidence_id=evidence_id,
        artifact_path="artifact.jar",
        containment_chain=(),
        location=_LOCATION,
        algorithm=SpecificAlgorithm(name=name),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=tier,
        confidence=score(tier, 0),
    )


def _family_evidence(evidence_id: str, name: str, tier: FamilyOnlyTier) -> EvidenceRecord:
    return build_family_evidence(
        evidence_id=evidence_id,
        artifact_path="artifact.jar",
        containment_chain=(),
        location=_LOCATION,
        family=AlgorithmFamily(name=name),
        producer_module="M3",
        producer_tier=tier,
        confidence=score(tier, 0),
    )


def test_empty_evidence_yields_no_assets() -> None:
    assert collapse_occurrences(()) == ()


def test_multiple_occurrences_of_the_same_algorithm_collapse_into_one_asset() -> None:
    evidence = (
        _algo_evidence("e1", "AES", SpecificAlgorithmTier.CALL_SITE),
        _algo_evidence("e2", "AES", SpecificAlgorithmTier.CALL_SITE),
        _algo_evidence("e3", "AES", SpecificAlgorithmTier.CALL_SITE),
    )
    assets = collapse_occurrences(evidence)
    assert len(assets) == 1
    assert hypothesis_name(assets[0].hypothesis) == "AES"
    assert assets[0].occurrences == ("e1", "e2", "e3")


def test_same_tier_repeated_does_not_escalate_confidence() -> None:
    # Three occurrences from the *same* producer tier is volume, not
    # independent corroboration (architecture doc §11 distinguishes rule 5
    # collapsing from rule 2 escalation) — confidence stays at the
    # uncorroborated score for that tier.
    evidence = tuple(
        _algo_evidence(f"e{i}", "AES", SpecificAlgorithmTier.CALL_SITE) for i in range(5)
    )
    assets = collapse_occurrences(evidence)
    assert assets[0].confidence == score(SpecificAlgorithmTier.CALL_SITE, 0)


def test_two_distinct_tiers_escalate_confidence() -> None:
    evidence = (
        _algo_evidence("e1", "AES", SpecificAlgorithmTier.CALL_SITE),
        _algo_evidence("e2", "AES", SpecificAlgorithmTier.N2_METADATA),
    )
    assets = collapse_occurrences(evidence)
    assert len(assets) == 1
    assert assets[0].confidence == Confidence.VERY_HIGH
    assert set(assets[0].producer_tiers) == {
        SpecificAlgorithmTier.CALL_SITE,
        SpecificAlgorithmTier.N2_METADATA,
    }


def test_library_declared_never_drags_confidence_below_a_stronger_tier() -> None:
    # LIBRARY_DECLARED's own score is capped at LOW regardless of
    # corroboration (confidence.py's table) — that invariant must survive
    # the escalate() fold unmodified, not be re-implemented here.
    evidence = (
        _algo_evidence("e1", "AES", SpecificAlgorithmTier.LIBRARY_DECLARED),
        _algo_evidence("e2", "AES", SpecificAlgorithmTier.CALL_SITE),
    )
    assets = collapse_occurrences(evidence)
    assert assets[0].confidence == Confidence.VERY_HIGH  # dominated by CALL_SITE, not dragged down


def test_distinct_algorithms_produce_separate_assets_in_first_seen_order() -> None:
    evidence = (
        _algo_evidence("e1", "AES", SpecificAlgorithmTier.CALL_SITE),
        _algo_evidence("e2", "RSA", SpecificAlgorithmTier.CALL_SITE),
    )
    assets = collapse_occurrences(evidence)
    assert [hypothesis_name(a.hypothesis) for a in assets] == ["AES", "RSA"]


def test_family_and_specific_hypotheses_with_the_same_name_never_collapse() -> None:
    # Rule 7 (refuse to over-specify): a family-level "Foo" and a
    # specific-level "Foo" must never merge into one asset, even if their
    # names happen to coincide — the type distinction is load-bearing.
    evidence = (
        _family_evidence("e1", "Foo", FamilyOnlyTier.N5_STRUCTURAL),
        _algo_evidence("e2", "Foo", SpecificAlgorithmTier.CALL_SITE),
    )
    assets = collapse_occurrences(evidence)
    assert len(assets) == 2
    assert {type(a.hypothesis).__name__ for a in assets} == {"AlgorithmFamily", "SpecificAlgorithm"}


# --- Gap-closure roadmap Phase 4: quantifying the "collapses too coarsely"
# risk against real evidence shapes, not assumption. ---


def test_operationally_unrelated_rsa_call_sites_collapse_and_lose_location() -> None:
    """The real collision case: two *genuinely unrelated* real-world RSA
    call sites (one encrypting user data in one class, an entirely
    different method in a different class validating a license signature)
    both produce `SpecificAlgorithm(name="RSA")` at `CALL_SITE` — same
    type, same name, by construction (collapse.py's key is exactly
    `(type(hypothesis), hypothesis_name)`, nothing else). This measures
    what the roadmap's "correlation groups too coarsely" concern actually
    does today: it collapses them into one asset, and none of the two
    distinct `Location`/`operation`/`containment_chain` values that
    distinguished them survives into the `CryptographicAsset` itself —
    only bare evidence_id strings do. Recovering "where did occurrence N
    come from" requires a manual join back into the original evidence
    list by ID; `collapse.py` does not do this automatically and nothing
    downstream in `correlate.py` restores it either (confirmed: collapse
    runs first, before decompose/link/constrain/contradict).

    This is a real, measured effect, not a hypothetical — but per
    architecture doc §11 rule 5's own explicit intent ("one algorithm used
    in fifty places is one asset with fifty occurrences, not fifty
    assets"), a single merged RSA asset is the *documented, wanted*
    behavior for repeat/parallel occurrences of one algorithm. The gap
    this measurement actually surfaces is narrower than "the grouping key
    is wrong": it's that `occurrences` alone can't tell a consumer
    whether N occurrences are the same call site rescanned, N genuinely
    parallel uses of one algorithm, or N operationally-unrelated uses that
    happen to share a name — that distinction is only recoverable by a
    consumer willing to dereference every occurrence ID against the
    original `ScanResult.evidence` list, which this test demonstrates
    directly rather than assuming."""
    user_data_encryption = build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="app.jar",
        containment_chain=("app.jar", "com/example/UserDataCipher.class"),
        location=Location(file="com/example/UserDataCipher", function="encryptUserRecord"),
        algorithm=SpecificAlgorithm(name="RSA"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.CALL_SITE,
        confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
        operation="encrypt user record for storage",
    )
    license_validation = build_algorithm_evidence(
        evidence_id="e2",
        artifact_path="app.jar",
        containment_chain=("app.jar", "com/example/LicenseValidator.class"),
        location=Location(file="com/example/LicenseValidator", function="verifyLicenseSignature"),
        algorithm=SpecificAlgorithm(name="RSA"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.CALL_SITE,
        confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
        operation="verify license signature",
    )
    evidence = (user_data_encryption, license_validation)

    assets = collapse_occurrences(evidence)

    # Measured result: one asset, not two — confirmed conflation.
    assert len(assets) == 1
    assert hypothesis_name(assets[0].hypothesis) == "RSA"
    assert assets[0].occurrences == ("e1", "e2")

    # Measured result: the asset itself carries no location/operation/
    # containment trace distinguishing the two real occurrences.
    asset_fields = vars(assets[0])
    assert "location" not in asset_fields
    assert "operation" not in asset_fields
    assert "containment_chain" not in asset_fields

    # The only way to recover that these were operationally distinct is a
    # manual join back into the original evidence list by occurrence ID —
    # demonstrating this is possible (nothing is silently destroyed, only
    # left out of the CryptographicAsset view), not that it's convenient.
    by_id = {record.evidence_id: record for record in evidence}
    recovered_operations = {by_id[oid].operation for oid in assets[0].occurrences}
    assert recovered_operations == {"encrypt user record for storage", "verify license signature"}


def test_certificate_rsa_key_and_call_site_rsa_never_share_a_collapse_key() -> None:
    """Disproves the roadmap's own illustrative example ('a JVM jar with
    both a TLS certificate's RSA key and an unrelated RSA-based
    data-encryption call site') as a literal collapse.py collision: a
    parsed X.509 certificate's RSA key becomes a whole `CertificateMaterial`
    hypothesis (name = the cert's subject DN, per `hypothesis_name`'s own
    per-type dispatch — never `"RSA"`), while a `Cipher.getInstance("RSA/...")`
    call site becomes a `SpecificAlgorithm(name="RSA")` hypothesis. These
    are different Python types, so `collapse.py`'s
    `(type(hypothesis), hypothesis_name)` key can never put them in the
    same bucket regardless of any name coincidence — confirmed here
    directly rather than assumed, per this project's own measure-first
    discipline. The real collision case this project's grouping key can
    produce is measured separately above."""
    certificate_evidence = build_certificate_evidence(
        evidence_id="cert1",
        artifact_path="app.jar",
        containment_chain=("app.jar", "server.crt"),
        location=Location(file="server.crt"),
        certificate=CertificateMaterial(
            subject_name="CN=example.com",
            issuer_name="CN=example.com",
            key_algorithm="RSA",
        ),
        producer_module="M4",
        producer_tier=MaterialTier.M4_MATERIAL,
        confidence=Confidence.VERY_HIGH,
    )
    call_site_evidence = _algo_evidence("code1", "RSA", SpecificAlgorithmTier.CALL_SITE)

    assets = collapse_occurrences((certificate_evidence, call_site_evidence))

    assert len(assets) == 2
    assert {type(a.hypothesis).__name__ for a in assets} == {
        "CertificateMaterial",
        "SpecificAlgorithm",
    }
