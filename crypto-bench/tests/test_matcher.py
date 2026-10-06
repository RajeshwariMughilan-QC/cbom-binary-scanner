"""Tests for 3-level hierarchical matcher and decoy hit evaluation."""

import pytest
from scorer.vocabulary import Vocabulary
from scorer.ground_truth import GroundTruthRecord, Finding
from scorer.matcher import Matcher, ToolFindingItem


@pytest.fixture
def sample_gt() -> GroundTruthRecord:
    return GroundTruthRecord(
        input_id="sample/aes_gcm_test",
        sha256="1234567890abcdef",
        type="native-elf",
        arch="x86_64",
        stripped=True,
        split="public",
        libraries=[{"name": "OpenSSL", "version": "3.3.2"}],
        derivation="EVP_aes_256_gcm call in source",
        findings=[
            Finding(
                algorithm="AES-256-GCM",
                family="AES",
                params={"key_bits": 256, "mode": "GCM"},
                usage="called",
                confidence="certain",
                evidence="main.c:10",
                category="native-api",
            )
        ],
        must_not_report=["DES", "RC4", "MD5"],
    )


def test_hierarchical_matching_levels(vocab: Vocabulary, sample_gt: GroundTruthRecord):
    matcher = Matcher(vocab)

    # 1. Exact match at all 3 levels
    perfect_finding = [
        ToolFindingItem(
            algorithm="AES-256-GCM",
            family="AES",
            params={"key_bits": 256, "mode": "GCM"},
            usage="called",
        )
    ]
    res = matcher.match(sample_gt, perfect_finding)
    assert res.tp_family == 1 and res.fp_family == 0 and res.fn_family == 0
    assert res.tp_algorithm == 1 and res.fp_algorithm == 0 and res.fn_algorithm == 0
    assert res.tp_params == 1 and res.fp_params == 0 and res.fn_params == 0
    assert res.decoy_hits == 0

    # 2. Match at family level only (e.g. tool reports generic AES)
    family_only_finding = [
        ToolFindingItem(
            algorithm="AES",
            family="AES",
        )
    ]
    res2 = matcher.match(sample_gt, family_only_finding)
    assert res2.tp_family == 1 and res2.fn_family == 0
    assert res2.tp_algorithm == 0 and res2.fn_algorithm == 1  # AES != AES-256-GCM
    assert res2.tp_params == 0 and res2.fn_params == 1

    # 3. Match at algorithm level but parameter mismatch
    param_mismatch_finding = [
        ToolFindingItem(
            algorithm="AES-256-GCM",
            family="AES",
            params={"key_bits": 128, "mode": "GCM"},  # key length mismatch
        )
    ]
    res3 = matcher.match(sample_gt, param_mismatch_finding)
    assert res3.tp_family == 1
    assert res3.tp_algorithm == 1
    assert res3.tp_params == 0 and res3.fn_params == 1


def test_decoy_detection(vocab: Vocabulary, sample_gt: GroundTruthRecord):
    matcher = Matcher(vocab)

    # Tool reports legitimate finding PLUS a decoy (DES) from must_not_report
    findings = [
        ToolFindingItem(algorithm="AES-256-GCM"),
        ToolFindingItem(algorithm="DES"),
    ]
    res = matcher.match(sample_gt, findings)
    assert res.decoy_hits >= 1
    assert any("DES" in d for d in res.decoy_details)


def test_usage_accuracy_tracking(vocab: Vocabulary):
    matcher = Matcher(vocab)

    gt = GroundTruthRecord(
        input_id="usage/test",
        sha256="abc",
        type="small-app",
        arch="x86_64",
        stripped=False,
        split="public",
        libraries=[],
        derivation="Testing usage",
        findings=[
            Finding(
                algorithm="RSA-2048",
                family="RSA",
                usage="called",
                confidence="certain",
                evidence="main",
                category="native-api",
            ),
            Finding(
                algorithm="SHA-256",
                family="SHA-2",
                usage="linked_only",
                confidence="certain",
                evidence="unused",
                category="native-symbols",
            ),
        ],
        must_not_report=[],
    )

    # Tool correctly identifies RSA as called and SHA-256 as linked_only
    correct_findings = [
        ToolFindingItem(algorithm="RSA-2048", usage="called"),
        ToolFindingItem(algorithm="SHA-256", usage="linked_only"),
    ]
    res = matcher.match(gt, correct_findings)
    assert res.usage_total == 2
    assert res.usage_correct == 2

    # Tool incorrectly reports SHA-256 as called
    incorrect_findings = [
        ToolFindingItem(algorithm="RSA-2048", usage="called"),
        ToolFindingItem(algorithm="SHA-256", usage="called"),
    ]
    res2 = matcher.match(gt, incorrect_findings)
    assert res2.usage_total == 2
    assert res2.usage_correct == 1
