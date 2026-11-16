"""A component whose `--ghidra` call sites state several key sizes becomes one per size.

The shape is the libressl `rsa2048_oaep_sha256+rsa3072_keygen` program's: RSA named once by the
import table, then a 3072-bit keygen in one function and a 2048-bit keygen with OAEP / SHA-256
in another.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.parameters import CallSite, split_by_key_size
from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
from cbom_binary_scanner._internal.evidence import (
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.params.apply import ParamFinding
from cbom_binary_scanner._internal.params.report import ParameterReport
from cbom_binary_scanner._internal.result import ScanResult

_FILE = "app"


def _finding(
    caller: str,
    address: str,
    symbol: str,
    algorithm: str,
    field: str,
    value: str | int,
    unit: str = "",
) -> ParamFinding:
    return ParamFinding(
        rule_id=f"r.{symbol}",
        origin="test",
        symbol=symbol,
        caller=caller,
        address=address,
        algorithm=algorithm,
        operation="",
        field=field,
        values=(value,),
        unit=unit,
        source="argument",
    )


_FINDINGS = (
    _finding("ossl_rsa_keygen", "001013ae", "RSA_generate_key_ex", "RSA", "key_size", 3072, "bits"),
    _finding("run_oaep", "0010144b", "RSA_generate_key_ex", "RSA", "key_size", 2048, "bits"),
    _finding("run_oaep", "001014bf", "RSA_pkey_ctx_ctrl", "RSA", "padding", "OAEP"),
    _finding("run_oaep", "001014ee", "EVP_PKEY_CTX_ctrl", "RSA-OAEP", "hash_algorithm", "SHA-256"),
)


def _doc(findings: tuple[ParamFinding, ...]):  # type: ignore[no-untyped-def]
    evidence = (
        build_algorithm_evidence(
            evidence_id="e1",
            artifact_path=_FILE,
            containment_chain=(_FILE,),
            location=Location(file=_FILE, function="RSA_free"),
            algorithm=SpecificAlgorithm(name="RSA"),
            evidence_type=EvidenceType.STATIC,
            producer_module="M3",
            producer_tier=SpecificAlgorithmTier.N2_METADATA,
            confidence=score(SpecificAlgorithmTier.N2_METADATA, 0),
        ),
    )
    report = ParameterReport(
        file=_FILE,
        engine="ghidra",
        status="ok",
        detail="",
        seconds=1.0,
        cached=False,
        go_release="",
        findings=findings,
        language="c",
    )
    result = ScanResult(
        artifact_path=_FILE,
        evidence=evidence,
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        assets=collapse_occurrences(evidence),
        parameters=(report,),
    )
    return build_cbom_ir(result)


def test_two_key_sizes_become_two_components_each_with_its_own_calls() -> None:
    rsa = {c.parameter_set_identifier: c for c in _doc(_FINDINGS).components}
    assert set(rsa) == {"2048", "3072"}
    big, small = rsa["3072"], rsa["2048"]
    assert (big.name, small.name) == ("RSA-3072", "RSA-2048")
    assert [s["address"] for s in big.call_sites] == ["001013ae"]
    assert [s["address"] for s in small.call_sites] == ["0010144b", "001014bf", "001014ee"]
    # OAEP belongs to the 2048-bit key only
    assert (big.padding, small.padding) == (None, "oaep")
    assert dict(small.parameter_summary) == {
        "key_size": "2048 bits",
        "padding": "OAEP",
        "hash_algorithm": "SHA-256",
    }
    assert len({big.bom_ref, small.bom_ref}) == 2
    assert big.occurrences == small.occurrences  # the import evidence backs both


def test_one_key_size_is_not_split() -> None:
    (rsa,) = _doc(_FINDINGS[1:]).components
    assert (rsa.name, rsa.parameter_set_identifier, rsa.padding) == ("RSA", "2048", "oaep")


def test_a_call_in_a_function_with_no_one_size_stays_on_the_unsized_component() -> None:
    stray = _finding("elsewhere", "00102000", "RSA_pkey_ctx_ctrl", "RSA", "padding", "PSS")
    names = sorted(c.name for c in _doc((*_FINDINGS, stray)).components)
    assert names == ["RSA", "RSA-2048", "RSA-3072"]


def test_unkeyed_primitives_are_not_split() -> None:
    sites: list[CallSite] = [
        {
            "file": "f",
            "caller": "c",
            "parameters": {"key_size": {"values": [n], "unit": "bits", "exact": True}},
        }
        for n in (128, 256)
    ]
    assert split_by_key_size(sites, "hash") == [(None, sites)]
    assert [bits for bits, _ in split_by_key_size(sites, "block-cipher")] == ["128", "256"]
