"""Phase 5 Step 3 — the reflection detector.

`Class.forName(...)` bypasses `resolver.py`'s call-site scan entirely: it
loads *some* class dynamically, and if that class turns out to be a JCA
provider/algorithm implementation, ordinary static analysis of the reflected
class name is the only way to know. When the class-name argument resolves
to a literal (via the same bounded value-flow engine `resolver.py` uses,
`flow.py`), we know exactly what was loaded and no separate finding is
needed — the "usual" call-site logic already has full information. When it
*doesn't* resolve, staying silent is the failure mode this module exists to
prevent: a reflective crypto call that goes undetected reads as "no crypto
here," a false negative dressed up as a clean scan. So an unresolvable
reflective load emits a low-confidence, family-only finding
(`FamilyOnlyTier.REFLECTION_UNVERIFIED`) — honestly stating "reflection
happened, target unknown" rather than staying silent or guessing what was
loaded.

The class-name argument is always argument 0 of both real `Class.forName`
overloads (`Class.forName(String)` and `Class.forName(String, boolean,
ClassLoader)`) — `flow.py`'s real operand-stack simulation locates it
correctly regardless of how the trailing `boolean`/`ClassLoader` arguments
were constructed, the same fix that let `resolver.py` drop its old
one-/two-string-argument-only restriction.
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
    """Count of `Class.forName(...)` call sites in `method` whose class-name
    argument could not be resolved to a literal."""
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
    """Flag every unresolvable `Class.forName(...)` call site across every
    class parsed from one containment unit. `classes` must all come from the
    same unit, matching `resolver.analyze_managed_classes`'s contract — the
    same bounded cross-class chain resolution is reused here."""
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
