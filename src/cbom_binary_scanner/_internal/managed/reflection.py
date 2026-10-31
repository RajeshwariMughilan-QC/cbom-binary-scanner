"""Detect unresolved reflective class loads (`Class.forName`).

If the class name resolves to a literal (via `flow.py`), normal call-site
analysis covers it. If not, staying silent would look like "no crypto", so a
low-confidence `FamilyOnlyTier.REFLECTION_UNVERIFIED` finding is emitted.

The class name is argument 0 of both `forName` overloads; `flow.py` finds it
however the other arguments were built.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    AlgorithmFamily,
    CoverageRecord,
    EvidenceRecord,
    FamilyOnlyTier,
    Location,
    build_family_evidence,
)
from cbom_binary_scanner._internal.managed.classfile import InsnKind, ParsedClass, ParsedMethod
from cbom_binary_scanner._internal.managed.flow import (
    ResolveChain,
    descriptor_params,
    find_argument_candidates,
    make_chain_resolver,
    simulate,
)

_CLASS_FOR_NAME = ("java/lang/Class", "forName")
_UNVERIFIED_REFLECTION_FAMILY = "reflective class load (target unresolved)"


def _find_unresolved_reflective_loads(method: ParsedMethod, resolve_chain: ResolveChain) -> int:
    """Number of `Class.forName` calls in `method` whose class name is not a known literal."""
    unresolved = 0
    for _idx, insn, stack_before in simulate(method.instructions, resolve_chain):
        if insn.kind is not InsnKind.INVOKE or insn.member is None:
            continue
        if (insn.member.owner_internal_name, insn.member.member_name) != _CLASS_FOR_NAME:
            continue
        argument_count = len(descriptor_params(insn.member.descriptor))
        candidates = find_argument_candidates(stack_before, argument_count, 0)
        if not candidates:
            unresolved += 1
    return unresolved


@dataclass(frozen=True)
class ReflectionResult:
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"m2-reflect-{counter[0]}"


def analyze_reflection(
    classes: tuple[ParsedClass, ...],
    artifact_path: str,
    containment_chain: tuple[str, ...],
) -> ReflectionResult:
    """Flag unresolved `Class.forName` calls across all classes of one containment unit."""
    methods_by_class: dict[str, dict[tuple[str, str], ParsedMethod]] = {
        c.this_class: {(m.name, m.descriptor): m for m in c.methods} for c in classes
    }
    resolve_chain = make_chain_resolver(methods_by_class)

    id_counter = [0]
    evidence: list[EvidenceRecord] = []

    for parsed_class in classes:
        for method in parsed_class.methods:
            hit_count = _find_unresolved_reflective_loads(method, resolve_chain)
            for _ in range(hit_count):
                evidence.append(
                    build_family_evidence(
                        evidence_id=_next_id(id_counter),
                        artifact_path=artifact_path,
                        containment_chain=containment_chain,
                        location=Location(file=parsed_class.this_class, function=method.name),
                        family=AlgorithmFamily(name=_UNVERIFIED_REFLECTION_FAMILY),
                        producer_module="M2",
                        producer_tier=FamilyOnlyTier.REFLECTION_UNVERIFIED,
                        confidence=score(FamilyOnlyTier.REFLECTION_UNVERIFIED, 0),
                        operation="reflective class load",
                        detection_method="jvm-bytecode:class-forname",
                    )
                )

    return ReflectionResult(evidence=tuple(evidence), coverage=())
