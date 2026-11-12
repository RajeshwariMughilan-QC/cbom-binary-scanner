"""Cross-class JVM crypto call-site resolver.

Grounded in ADR 0004 (BouncyCastle `AES$Mappings`, `PBEPBKDF2$BasePBKDF2`).
Resolves three shapes:
1. Direct: a string literal pushed right before a JCA factory call.
2. Divergent branches into one local: both values are reported.
3. Chained getters, in any parsed class, up to 3 hops, cycle-guarded.

Left as `UNRESOLVED_CRYPTO_CALLS`: values built by concatenation with
non-constant parts, loaded from config, or known only at runtime.

Provider-internal code (`org/bouncycastle/...`, `sun/security/...`) is
registration, not usage, so it gets `LIBRARY_DECLARED`, not `CALL_SITE`.

The algorithm is argument 0 of `getInstance`; `flow.py`'s stack simulation
finds it whatever follows (e.g. `getInstance(algorithm, new SomeProvider())`).
See `flow.py` for its one limitation.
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
from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.bouncycastle import (
    STATIC_FACTORY,
    algorithm_class,
    hmac_name,
    is_hmac_class,
    mode_class,
    tracked_jvm_classes,
)
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    ParsedClass,
    ParsedMethod,
)
from cbom_binary_scanner._internal.managed.flow import (
    ResolveChain,
    StackEntry,
    array_lengths_of,
    descriptor_params,
    find_argument_entry,
    int_values_of,
    literals,
    make_chain_resolver,
    simulate,
    site_ids_of,
)
from cbom_binary_scanner._internal.managed.jca_parameters import (
    BUILDER_CLASSES,
    BUILDER_SIZE_METHODS,
    BUILDER_SPEC_METHODS,
    CONSTRUCTED_FINDINGS,
    CRYPTO_FACTORY_METHODS,
    DEFAULT_ALGORITHM_FACTORIES,
    INHERITING_CALLS,
    KEY_CONSUMER_CALLS,
    KEY_TYPES,
    PARAMETER_SPECS,
    SIZE_OR_SPEC_CALLS,
    SPEC_TO_RECEIVER_CALLS,
    TRACKED_CLASSES,
    Arg,
    SiteParameters,
    secret_key_spec_algorithm,
    spec_parameters,
)

# Known JCA-provider implementation package prefixes — a class living here is
# registration/engine-internal code (ADR 0004 finding #2: the real
# AES$Mappings shape), not application call-site usage. Extensible: add a
# prefix here, not a special case elsewhere.
_PROVIDER_INTERNAL_PACKAGE_PREFIXES = (
    "org/bouncycastle/",
    "org/spongycastle/",
    "com/sun/crypto/provider/",
    "sun/security/",
    "org/conscrypt/",
    "com/android/org/bouncycastle/",
    "com/android/org/conscrypt/",
)


def _is_provider_internal(internal_class_name: str) -> bool:
    return any(internal_class_name.startswith(p) for p in _PROVIDER_INTERNAL_PACKAGE_PREFIXES)


def _parse_jca_transformation(value: str) -> tuple[str, CryptoParameters]:
    """Split a JCA transformation: `"AES/GCM/NoPadding"` -> (`"AES"`, `"GCM"`, `"NoPadding"`).

    A bare name (`"SHA-256"`) gives empty mode and padding."""
    parts = value.split("/")
    algorithm = parts[0]
    mode = parts[1] if len(parts) > 1 and parts[1] else None
    padding = parts[2] if len(parts) > 2 and parts[2] else None
    return algorithm, CryptoParameters(mode=mode, padding=padding)


_STRING = "Ljava/lang/String;"
_SPEC_PARAMETER = "Ljava/security/spec/AlgorithmParameterSpec;"


@dataclass
class _Site:
    """One crypto object created in a method, and what later calls said about it."""

    index: int
    insn: Insn
    operation: str
    algorithms: tuple[str, ...]
    parameters: SiteParameters = field(default_factory=SiteParameters)
    unresolved: bool = False


def _argument(entry: StackEntry) -> Arg:
    return Arg(
        strings=literals(entry),
        ints=int_values_of(entry),
        array_lengths=array_lengths_of(entry),
        sites=site_ids_of(entry),
    )


def _bouncycastle_owners(instructions: tuple[Insn, ...]) -> frozenset[str]:
    """The BouncyCastle lightweight-API classes this method constructs or calls."""
    owners: set[str] = set()
    for insn in instructions:
        if insn.kind is InsnKind.NEW and insn.text:
            owners.add(insn.text)
        elif insn.kind is InsnKind.INVOKE and insn.member is not None:
            owners.add(insn.member.owner_internal_name)
    return tracked_jvm_classes(frozenset(owners))


def _bouncycastle_site(
    sites: dict[int, _Site],
    owner: str,
    site_ids: tuple[int, ...],
    arguments: list[Arg],
    insn: Insn,
) -> None:
    """`new AESEngine()` names an algorithm; `new GCMBlockCipher(engine)` adds a mode to the
    engine it wraps; `new HMac(digest)` turns its digest into an HMAC (managed/bouncycastle.py)."""
    named = algorithm_class(owner)
    if named is not None:
        algorithm, operation = named
        for site_id in site_ids:
            sites[site_id] = _Site(site_id, insn, operation, (algorithm,))
        return
    wrapped = [s for s in (arguments[0].sites if arguments else ()) if s in sites]
    mode = mode_class(owner)
    if mode is not None:
        for site_id in wrapped:
            sites[site_id].parameters.add_mode(mode)
    elif is_hmac_class(owner):
        for site_id in wrapped:
            digest = sites[site_id]
            if digest.operation == "message_digest":
                digest.operation = "mac"
                digest.algorithms = tuple(hmac_name(a) for a in digest.algorithms)


def _walk_method(
    instructions: tuple[Insn, ...],
    resolve_chain: ResolveChain,
    *,
    follow_bouncycastle: bool = True,
) -> dict[int, _Site]:
    """Crypto objects a method creates, with the parameters later calls set.

    One pass over `flow.simulate`. Each created object is tagged with its
    instruction, and the tag follows the value, so `kpg.initialize(2048)` finds
    its `getInstance("RSA")`. Objects stored in fields or built elsewhere get no size.

    `follow_bouncycastle` is off for BouncyCastle's own classes: its engines constructing
    each other is the library's implementation, not an application's use.
    """
    sites: dict[int, _Site] = {}
    constructed: dict[int, tuple[str, SiteParameters]] = {}  # parameter objects by `new` index
    tag_calls: dict[tuple[str, str], bool] = dict.fromkeys(CRYPTO_FACTORY_METHODS, False)
    tag_calls.update(dict.fromkeys(DEFAULT_ALGORITHM_FACTORIES, False))
    tag_calls.update(dict.fromkeys(INHERITING_CALLS, True))
    bc_owners = _bouncycastle_owners(instructions) if follow_bouncycastle else frozenset()
    # BouncyCastle 1.73+ static factories: `AESEngine.newInstance()`,
    # `GCMBlockCipher.newInstance(engine)`
    tag_calls.update({(o, STATIC_FACTORY): False for o in bc_owners})

    for idx, insn, stack_before in simulate(
        instructions,
        resolve_chain,
        tag_calls=tag_calls,
        tag_new=TRACKED_CLASSES | bc_owners,
        inherit_owners=BUILDER_CLASSES,
    ):
        if insn.kind is not InsnKind.INVOKE or insn.member is None:
            continue
        member = insn.member
        owner, name = member.owner_internal_name, member.member_name
        params = descriptor_params(member.descriptor)
        count = len(params)
        has_receiver = insn.opcode != op.INVOKESTATIC
        if len(stack_before) < count + (1 if has_receiver else 0):
            continue
        arguments = [_argument(find_argument_entry(stack_before, count, i)) for i in range(count)]
        receivers = site_ids_of(stack_before[-count - 1]) if has_receiver and count >= 0 else ()
        key = (owner, name)

        if key in CRYPTO_FACTORY_METHODS and params and params[0] == _STRING:
            sites[idx] = _Site(
                idx,
                insn,
                CRYPTO_FACTORY_METHODS[key],
                arguments[0].strings,
                unresolved=not arguments[0].strings,
            )
        elif key in DEFAULT_ALGORITHM_FACTORIES:
            operation, algorithm = DEFAULT_ALGORITHM_FACTORIES[key]
            sites[idx] = _Site(idx, insn, operation, (algorithm,))
        elif owner in bc_owners and name == "<init>":
            _bouncycastle_site(sites, owner, receivers, arguments, insn)
        elif owner in bc_owners and name == STATIC_FACTORY and not has_receiver:
            _bouncycastle_site(sites, owner, (idx,), arguments, insn)
        elif name == "<init>" and owner in TRACKED_CLASSES:
            for site_id in receivers:
                if owner in PARAMETER_SPECS or owner in BUILDER_CLASSES:
                    constructed[site_id] = (owner, spec_parameters(owner, arguments))
                    continue
                algorithms: tuple[str, ...] = ("SecureRandom",)
                found_params = SiteParameters()
                if owner == "javax/crypto/spec/SecretKeySpec":
                    algorithms = secret_key_spec_algorithm(arguments)
                    found_params = spec_parameters(owner, arguments)
                sites[site_id] = _Site(
                    site_id,
                    insn,
                    CONSTRUCTED_FINDINGS[owner],
                    algorithms,
                    found_params,
                    unresolved=not algorithms,
                )
        elif owner in BUILDER_CLASSES and params:
            for site_id in receivers:
                if site_id not in constructed:
                    continue
                builder = constructed[site_id][1]
                if name in BUILDER_SIZE_METHODS and params[0] == "I":
                    builder.add_size(*arguments[0].ints)
                elif name in BUILDER_SPEC_METHODS:
                    for spec_id in arguments[0].sites:
                        if spec_id in constructed:
                            builder.absorb(constructed[spec_id][1])
        elif key in SIZE_OR_SPEC_CALLS and params:
            targets = [sites[r] for r in receivers if r in sites]
            if params[0] == "I":
                for site in targets:
                    site.parameters.add_size(*arguments[0].ints)
            elif params[0] == _SPEC_PARAMETER:
                for spec_id in arguments[0].sites:
                    if spec_id in constructed:
                        for site in targets:
                            site.parameters.absorb(constructed[spec_id][1])
        elif key in SPEC_TO_RECEIVER_CALLS and params:
            for spec_id in arguments[0].sites:
                if spec_id in constructed:
                    for site_id in receivers:
                        if site_id in sites:
                            sites[site_id].parameters.absorb(constructed[spec_id][1])
        elif key in KEY_CONSUMER_CALLS:
            for position, param in enumerate(params):
                if param not in KEY_TYPES:
                    continue
                for origin in arguments[position].sites:
                    if origin not in sites:
                        continue
                    for site_id in receivers:
                        if site_id in sites and site_id != origin:
                            sites[site_id].parameters.absorb(sites[origin].parameters)
    return sites


@dataclass(frozen=True)
class ManagedResolverResult:
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"m2-{counter[0]}"


def analyze_managed_classes(
    classes: tuple[ParsedClass, ...],
    artifact_path: str,
    containment_chain: tuple[str, ...],
) -> ManagedResolverResult:
    """Resolve JVM crypto call sites across all classes of one containment unit (e.g. a `.jar`).

    `classes` must all come from the same unit."""
    methods_by_class: dict[str, dict[tuple[str, str], ParsedMethod]] = {
        c.this_class: {(m.name, m.descriptor): m for m in c.methods} for c in classes
    }
    resolve_chain = make_chain_resolver(methods_by_class)

    id_counter = [0]
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []

    for parsed_class in classes:
        provider_internal = _is_provider_internal(parsed_class.this_class)
        tier = (
            SpecificAlgorithmTier.LIBRARY_DECLARED
            if provider_internal
            else SpecificAlgorithmTier.CALL_SITE
        )
        for method in parsed_class.methods:
            for site in sorted(
                _walk_method(
                    method.instructions,
                    resolve_chain,
                    follow_bouncycastle=not provider_internal,
                ).values(),
                key=lambda s: s.index,
            ):
                if site.unresolved or not site.algorithms:
                    member = site.insn.member
                    assert member is not None
                    coverage.append(
                        CoverageRecord(
                            CoverageFlag.UNRESOLVED_CRYPTO_CALLS,
                            detail=(
                                f"{parsed_class.this_class}.{method.name} -> "
                                f"{member.owner_internal_name}.{member.member_name}"
                            ),
                        )
                    )
                    continue
                for value in site.algorithms:
                    algorithm, parameters = _parse_jca_transformation(value)
                    # One finding per distinct key size: RSA-1024 and RSA-4096 are
                    # different findings, and must not be collapsed to "RSA".
                    key_sizes: list[int | None] = list(site.parameters.key_sizes) or [None]
                    for key_size in key_sizes:
                        evidence.append(
                            build_algorithm_evidence(
                                evidence_id=_next_id(id_counter),
                                artifact_path=artifact_path,
                                containment_chain=containment_chain,
                                location=Location(
                                    file=parsed_class.this_class, function=method.name
                                ),
                                algorithm=SpecificAlgorithm(name=algorithm),
                                evidence_type=EvidenceType.STATIC,
                                producer_module="M2",
                                producer_tier=tier,
                                confidence=score(tier, 0),
                                operation=site.operation,
                                parameters=replace(
                                    parameters,
                                    # a BouncyCastle mode wrapper (`GCMBlockCipher(engine)`)
                                    mode=parameters.mode
                                    or (
                                        site.parameters.modes[0] if site.parameters.modes else None
                                    ),
                                    key_size=key_size,
                                    curve=site.parameters.curves[0]
                                    if site.parameters.curves
                                    else None,
                                ),
                                detection_method=f"jvm-bytecode:{site.operation}",
                                provider_internal=provider_internal,
                            )
                        )

    if not evidence:
        coverage.append(CoverageRecord(CoverageFlag.MANAGED_NO_CRYPTO_RESOLVED))

    return ManagedResolverResult(evidence=tuple(evidence), coverage=tuple(coverage))
