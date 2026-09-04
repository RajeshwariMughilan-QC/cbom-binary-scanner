"""Tests against the real `CryptoIl.dll` fixture — end-to-end
`analyze_cil_methods()` evidence/coverage output for every shape the
.NET IL phase's plan called for, mirroring `test_resolver.py`'s own
real-fixture-driven structure for the JVM side."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    SpecificAlgorithmTier,
    hypothesis_name,
)
from cbom_binary_scanner._internal.managed.cilfile import build_cil_methods_by_rid
from cbom_binary_scanner._internal.managed.dotnet_metadata import parse_dotnet_metadata
from cbom_binary_scanner._internal.managed.dotnet_resolver import analyze_cil_methods

FIXTURE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoIl.dll"
)


def _analyze() -> tuple:  # type: ignore[type-arg]
    data = FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    methods = build_cil_methods_by_rid(data, metadata)
    result = analyze_cil_methods(methods, "CryptoIl.dll", ())
    return result.evidence, result.coverage


def test_direct_literal_and_const_folded_resolve_as_call_site_evidence() -> None:
    evidence, _coverage = _analyze()
    by_location = {
        (e.location.file, e.location.function): hypothesis_name(e.hypothesis) for e in evidence
    }
    assert by_location[("DirectLiteral", "UseCipher")] == "AES"
    assert by_location[("ConstFolded", "UseCipher")] == "DES"
    for e in evidence:
        is_target = e.location.function == "UseCipher" and e.location.file in (
            "DirectLiteral",
            "ConstFolded",
        )
        if is_target:
            assert e.producer_tier is SpecificAlgorithmTier.CALL_SITE
            assert e.detection_method == "cil-bytecode:name_driven_factory"


def test_branch_merged_produces_two_evidence_records() -> None:
    evidence, _coverage = _analyze()
    names = {
        hypothesis_name(e.hypothesis)
        for e in evidence
        if e.location.file == "BranchMerged" and e.location.function == "UseCipher"
    }
    assert names == {"AES", "TripleDES"}


def test_cross_method_chain_resolves_to_sha256() -> None:
    evidence, _coverage = _analyze()
    names = {
        hypothesis_name(e.hypothesis)
        for e in evidence
        if e.location.file == "CrossMethodChain" and e.location.function == "UseCipher"
    }
    assert names == {"SHA256"}


def test_parameter_passthrough_yields_unresolved_coverage_not_evidence() -> None:
    evidence, coverage = _analyze()
    assert not any(
        e.location.file == "ParameterPassthrough" and e.location.function == "UseCipher"
        for e in evidence
    )
    unresolved_details = [
        c.detail for c in coverage if c.flag is CoverageFlag.UNRESOLVED_CRYPTO_CALLS
    ]
    assert any(d is not None and "ParameterPassthrough.UseCipher" in d for d in unresolved_details)


def test_too_deep_chain_yields_unresolved_coverage_not_a_guess() -> None:
    evidence, coverage = _analyze()
    assert not any(
        e.location.file == "TooDeepChain" and e.location.function == "UseCipher" for e in evidence
    )
    unresolved_details = [
        c.detail for c in coverage if c.flag is CoverageFlag.UNRESOLVED_CRYPTO_CALLS
    ]
    assert any(d is not None and "TooDeepChain.UseCipher" in d for d in unresolved_details)
