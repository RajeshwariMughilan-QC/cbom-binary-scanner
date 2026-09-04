""".NET IL phase — the crypto-call-site resolver for CIL, mirroring
`resolver.py`'s JVM design against .NET's string-argument-based crypto
factories.

`dotnet_metadata.py`'s TypeRef/TypeDef declaration-only scan can see
"this assembly references `System.Security.Cryptography.Aes`" but has no
visibility into method bodies — so anything routed through a *name-driven*
factory (`CryptoConfig.CreateFromName("AES")`, the legacy
`HashAlgorithm.Create("SHA256")` style, etc.) was previously invisible:
the call site itself was never seen, let alone its argument.
`cil_flow.py`'s stack simulator (built the same way, for the same reason,
as `flow.py`) locates that argument correctly regardless of how the
other arguments were constructed.

Unlike the JVM side's JCA `"Algorithm/Mode/Padding"` transformation
strings, .NET's name-driven factories take a bare algorithm/friendly name
with no mode/padding convention to split out — the resolved candidate
*is* the algorithm name, used as-is.

There is no .NET analog of the JVM resolver's provider-internal package
demotion: a scanned .NET assembly calling `CryptoConfig.CreateFromName`
is, by construction, application code — the BCL's own crypto
implementation lives in a separate assembly (`System.Private.CoreLib`),
never a `TypeDef` row in the assembly being scanned. Every resolved
finding here is therefore `CALL_SITE` tier, unconditionally.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.managed.cil_flow import (
    ResolveChain,
    find_argument_candidates,
    make_chain_resolver,
    simulate,
)
from cbom_binary_scanner._internal.managed.cilfile import CilMethod, Insn, InsnKind

# (owner_name, method_name) -> a short label for EvidenceRecord.operation.
# Only the name-driven .NET crypto factories whose first argument is the
# algorithm name — the shape every finding here is anchored to. Type-based
# factories (`Aes.Create()`, no string argument) stay covered by
# dotnet_metadata.py's existing declaration-only path; there's no argument
# here for this resolver to resolve.
_CRYPTO_FACTORY_METHODS: dict[tuple[str, str], str] = {
    ("CryptoConfig", "CreateFromName"): "name_driven_factory",
    ("HashAlgorithm", "Create"): "hash_algorithm",
    ("SymmetricAlgorithm", "Create"): "symmetric_algorithm",
    ("AsymmetricAlgorithm", "Create"): "asymmetric_algorithm",
    ("KeyedHashAlgorithm", "Create"): "keyed_hash_algorithm",
    ("ECDsa", "Create"): "ecdsa_curve",
}
# CngAlgorithm's constructor (`newobj`) — a separate table since its
# "method name" for a constructor is `.ctor`, and it isn't a `Create`
# factory the way the rest of this table's entries are.
_CRYPTO_CONSTRUCTORS: dict[tuple[str, str], str] = {
    ("CngAlgorithm", ".ctor"): "cng_algorithm",
}


def _find_crypto_call_sites(
    instructions: tuple[Insn, ...], resolve_chain: ResolveChain
) -> list[tuple[Insn, str, tuple[str, ...]]]:
    hits: list[tuple[Insn, str, tuple[str, ...]]] = []
    for _idx, insn, stack_before in simulate(instructions, resolve_chain):
        if insn.kind is not InsnKind.CALL or insn.member is None:
            continue
        key = (insn.member.owner_name, insn.member.name)
        operation = _CRYPTO_FACTORY_METHODS.get(key) or _CRYPTO_CONSTRUCTORS.get(key)
        if operation is None:
            continue
        # The algorithm name is always the first argument of every factory
        # shape this table covers — real stack accounting finds it
        # correctly regardless of what the other arguments are (same
        # reasoning as the JVM resolver's own docstring).
        candidates = find_argument_candidates(stack_before, insn.member.signature.param_count, 0)
        hits.append((insn, operation, candidates))
    return hits


@dataclass(frozen=True)
class DotNetResolverResult:
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"m2-dotnet-cil-{counter[0]}"


def analyze_cil_methods(
    methods_by_rid: dict[int, CilMethod],
    artifact_path: str,
    containment_chain: tuple[str, ...],
) -> DotNetResolverResult:
    """Resolve .NET name-driven crypto call sites across every method
    captured from one assembly. `methods_by_rid` must all come from the
    same assembly — cross-method resolution looks up call targets by
    metadata token across exactly this set, nothing wider."""
    resolve_chain = make_chain_resolver(methods_by_rid)

    id_counter = [0]
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []

    for method in methods_by_rid.values():
        hits = _find_crypto_call_sites(method.instructions, resolve_chain)
        for insn, operation, candidates in hits:
            assert insn.member is not None  # guaranteed by _find_crypto_call_sites
            if not candidates:
                coverage.append(
                    CoverageRecord(
                        CoverageFlag.UNRESOLVED_CRYPTO_CALLS,
                        detail=(
                            f"{method.owner_name}.{method.name} -> "
                            f"{insn.member.owner_name}.{insn.member.name}"
                        ),
                    )
                )
                continue
            for algorithm in candidates:
                evidence.append(
                    build_algorithm_evidence(
                        evidence_id=_next_id(id_counter),
                        artifact_path=artifact_path,
                        containment_chain=containment_chain,
                        location=Location(file=method.owner_name, function=method.name),
                        algorithm=SpecificAlgorithm(name=algorithm),
                        evidence_type=EvidenceType.STATIC,
                        producer_module="M2",
                        producer_tier=SpecificAlgorithmTier.CALL_SITE,
                        confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
                        operation=operation,
                        detection_method=f"cil-bytecode:{operation}",
                    )
                )

    return DotNetResolverResult(evidence=tuple(evidence), coverage=tuple(coverage))
