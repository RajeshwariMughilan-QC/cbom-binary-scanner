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

**Parameters and type-based algorithms.** A name-driven call is not the only way .NET code
names an algorithm: `RSA.Create(1024)` and `new RSACng(4096)` name RSA by the *type* and put
the security level in an argument, and `aes.KeySize = 256` is a setter on the object
`Aes.Create()` returned. `dotnet_parameters.py` holds what each such call means; this module
tracks the object through the method (`cil_flow.simulate`'s object tokens) so the argument or
setter reaches the right object, and reports one finding per distinct key size, located at
the method that made the call. Where `ECDsa.Create` is given a curve built from
`ECCurve.NamedCurves.nistP256` or `CreateFromFriendlyName("...")` the curve is the
parameter, not the algorithm name.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    CryptoParameters,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.managed import cil_opcodes as op
from cbom_binary_scanner._internal.managed.cil_flow import (
    ResolveChain,
    StackEntry,
    array_lengths_of,
    find_argument_candidates,
    find_argument_entry,
    int_values_of,
    literals,
    make_chain_resolver,
    simulate,
    site_ids_of,
)
from cbom_binary_scanner._internal.managed.cilfile import CilMethod, Insn, InsnKind
from cbom_binary_scanner._internal.managed.dotnet_parameters import (
    CIPHER_MODES,
    CONSTRUCTED_TYPES,
    CRYPTO_NAMESPACE,
    CURVED_ALGORITHMS,
    FACTORY_TYPES,
    HASH_NAMES,
    IMPLIED_MODE,
    KEY_SIZE_SETTERS,
    MODE_SETTER,
    NAME_GETTER_OWNERS,
    PADDING_MODES,
    PADDING_SETTER,
    PASSTHROUGH_CALLS,
    PQC_FACTORY_METHODS,
    PQC_TYPES,
    SIZED_ALGORITHMS,
    operation_for,
    pqc_algorithm_name,
)
from cbom_binary_scanner._internal.managed.jca_parameters import Arg, SiteParameters

# (owner_name, method_name) -> a short label for EvidenceRecord.operation.
# Only the name-driven .NET crypto factories whose first argument is the
# algorithm name — the shape every finding here is anchored to. Type-based
# factories (`Aes.Create()`, `RSA.Create(1024)`) have no string argument; they are
# handled by the parameter-site pass below.
_CRYPTO_FACTORY_METHODS: dict[tuple[str, str], str] = {
    ("CryptoConfig", "CreateFromName"): "name_driven_factory",
    ("HashAlgorithm", "Create"): "hash_algorithm",
    ("SymmetricAlgorithm", "Create"): "symmetric_algorithm",
    ("AsymmetricAlgorithm", "Create"): "asymmetric_algorithm",
    ("KeyedHashAlgorithm", "Create"): "keyed_hash_algorithm",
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


@dataclass
class _Site:
    """One crypto object a method creates, and what its later calls said about it."""

    index: int
    algorithm: str
    operation: str
    parameters: SiteParameters = field(default_factory=SiteParameters)
    implied_mode: str | None = None


def _argument(entry: StackEntry) -> Arg:
    return Arg(
        strings=literals(entry),
        ints=int_values_of(entry),
        array_lengths=array_lengths_of(entry),
        sites=site_ids_of(entry),
    )


def _is_crypto_type(owner: str, namespace: str, known: dict[str, str]) -> bool:
    return owner in known and namespace == CRYPTO_NAMESPACE


def _creation_parameters(algorithm: str, owner: str, arguments: list[Arg]) -> SiteParameters:
    """What a creating call's arguments say: a key size, a curve, a key length from an array,
    or the hash of a key-derivation function."""
    found = SiteParameters()
    if algorithm in SIZED_ALGORITHMS:
        for argument in arguments:
            found.add_size(*argument.ints)
    if algorithm in CURVED_ALGORITHMS:
        for argument in arguments:
            found.add_curve(*argument.strings)
    if owner in IMPLIED_MODE and arguments:  # AesGcm / AesCcm take the key as a byte[]
        found.add_size(*(n * 8 for n in arguments[0].array_lengths))
    if algorithm == "PBKDF2":
        for argument in arguments:
            found.add_hash(*(s for s in argument.strings if s in HASH_NAMES))
    return found


def _walk_sites(method: CilMethod, resolve_chain: ResolveChain) -> dict[int, _Site]:
    sites: dict[int, _Site] = {}
    tag_calls: dict[tuple[str, str], bool] = {(t, "Create"): False for t in FACTORY_TYPES}
    tag_calls.update({(t, m): False for t in PQC_TYPES for m in PQC_FACTORY_METHODS})
    literal_calls: dict[tuple[str, str], str | None] = dict.fromkeys(PASSTHROUGH_CALLS)

    for idx, insn, stack_before in simulate(
        method.instructions,
        resolve_chain,
        tag_calls=tag_calls,
        tag_new=frozenset(CONSTRUCTED_TYPES),
        literal_calls=literal_calls,
        name_getter_owners=NAME_GETTER_OWNERS,
    ):
        if insn.kind is not InsnKind.CALL or insn.member is None:
            continue
        member = insn.member
        owner, name, namespace = member.owner_name, member.name, member.owner_namespace
        count = member.signature.param_count
        if len(stack_before) < count:
            continue
        arguments = [_argument(find_argument_entry(stack_before, count, i)) for i in range(count)]
        is_new = insn.opcode == op.NEWOBJ
        receivers: tuple[int, ...] = ()
        if member.signature.has_this and not is_new and len(stack_before) > count:
            receivers = site_ids_of(stack_before[-count - 1])

        if is_new and name == ".ctor" and _is_crypto_type(owner, namespace, CONSTRUCTED_TYPES):
            algorithm = CONSTRUCTED_TYPES[owner]
            sites[idx] = _Site(
                idx,
                algorithm,
                operation_for(algorithm, constructed=True),
                _creation_parameters(algorithm, owner, arguments),
                IMPLIED_MODE.get(owner),
            )
        elif name == "Create" and _is_crypto_type(owner, namespace, FACTORY_TYPES):
            algorithm = FACTORY_TYPES[owner]
            sites[idx] = _Site(
                idx,
                algorithm,
                operation_for(algorithm, constructed=False),
                _creation_parameters(algorithm, owner, arguments),
            )
        elif (
            name in PQC_FACTORY_METHODS
            and namespace == CRYPTO_NAMESPACE
            and owner in PQC_TYPES
            and arguments
        ):
            for value in arguments[0].strings:
                resolved = pqc_algorithm_name(value)
                if resolved is not None:
                    sites[idx] = _Site(idx, resolved, "key_generation")
        elif (owner, name) in KEY_SIZE_SETTERS and arguments:
            for site_id in receivers:
                if site_id in sites:
                    sites[site_id].parameters.add_size(*arguments[0].ints)
        elif (owner, name) == MODE_SETTER and arguments:
            for site_id in receivers:
                if site_id in sites:
                    names = (CIPHER_MODES.get(v, "") for v in arguments[0].ints)
                    sites[site_id].parameters.add_mode(*names)
        elif (owner, name) == PADDING_SETTER and arguments:
            for site_id in receivers:
                if site_id in sites:
                    names = (PADDING_MODES.get(v, "") for v in arguments[0].ints)
                    sites[site_id].parameters.add_padding(*names)
        elif owner == "Rfc2898DeriveBytes" and name == "Pbkdf2" and namespace == CRYPTO_NAMESPACE:
            site = _Site(idx, "PBKDF2", "kdf")
            for argument in arguments:
                site.parameters.add_hash(*(s for s in argument.strings if s in HASH_NAMES))
            sites[idx] = site
    return sites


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

        for site in sorted(_walk_sites(method, resolve_chain).values(), key=lambda s: s.index):
            found = site.parameters
            key_sizes: list[int | None] = list(found.key_sizes) or [None]
            mode = found.modes[0] if found.modes else site.implied_mode
            for key_size in key_sizes:
                evidence.append(
                    build_algorithm_evidence(
                        evidence_id=_next_id(id_counter),
                        artifact_path=artifact_path,
                        containment_chain=containment_chain,
                        location=Location(file=method.owner_name, function=method.name),
                        algorithm=SpecificAlgorithm(name=site.algorithm),
                        evidence_type=EvidenceType.STATIC,
                        producer_module="M2",
                        producer_tier=SpecificAlgorithmTier.CALL_SITE,
                        confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
                        operation=site.operation,
                        parameters=replace(
                            CryptoParameters(),
                            key_size=key_size,
                            curve=found.curves[0] if found.curves else None,
                            mode=mode,
                            padding=found.paddings[0] if found.paddings else None,
                            hash_algorithm=found.hashes[0] if found.hashes else None,
                        ),
                        detection_method=f"cil-bytecode:{site.operation}",
                    )
                )

    return DotNetResolverResult(evidence=tuple(evidence), coverage=tuple(coverage))
