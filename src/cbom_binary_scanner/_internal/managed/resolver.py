"""Phase 5 Step 2 — the cross-class JVM crypto-call-site resolver.

Design is grounded in real evidence, not assumed: see
docs/decisions/0004-managed-code-resolver-evidence.md (a real BouncyCastle
jar's `AES$Mappings`/`PBEPBKDF2$BasePBKDF2` classes) and the plan's "working
through the actual question" section. Concretely, this module resolves three
real, observed shapes, in order of how much of a real jar's crypto call
sites they cover:

1. **Direct adjacency** — a string literal (`ldc`) pushed immediately before
   a call to a known JCA factory method (`Cipher.getInstance`, etc.). The
   dominant real pattern (ADR 0004 finding #1).
2. **Divergent branches into a shared local slot** — `if (x) { v = "A"; }
   else { v = "B"; }` then a single use of `v`. Both `"A"` and `"B"` are
   reported (ADR 0004 finding #4) — never one guessed over the other.
3. **Chained getters, same class or another parsed class, bounded to 3
   hops** — a getter method whose own return value(s) resolve the same way,
   recursively, with a depth bound and a cycle guard so a pathological or
   adversarial call graph can't cause unbounded work (all input is hostile).

What stays `UNRESOLVED_CRYPTO_CALLS`, honestly, never guessed: a value built
from string concatenation of a non-constant part, loaded from external
config/resources, or requiring actual execution to know. This is exactly the
boundary ADR 0004 draws, not a gap in this resolver's engineering.

**Provider/consumer demotion**: a class in a package a known JCA provider
implementation lives in (`org/bouncycastle/...`, `sun/security/...`, ...) is
provider-internal registration code, not application usage — its findings
get `LIBRARY_DECLARED` (QDrishti's "weakest tier, never escalates") instead
of `CALL_SITE`.

**Argument location uses a real operand-stack simulation (`flow.py`), not a
fixed backward-instruction offset.** The algorithm string is always
argument 0 of a `getInstance`-style call, regardless of how many other
arguments follow or how they were constructed — `flow.py`'s stack simulator
locates it by real depth accounting, which is what let this module drop its
previous restriction to only the one- and two-string-argument overloads: a
`getInstance(algorithm, new SomeProvider())` call (a `Provider` *object*
argument, arbitrary-width construction) now correctly finds `algorithm`
too, not just the two shapes a fixed offset could safely enumerate. See
`flow.py`'s module docstring for exactly what stack simulation still can't
do (a value merge directly on the stack across a branch, with no
intermediate local variable).

The generic value-flow tracking this module builds on (stack simulation,
bounded cross-class chain resolution) lives in `flow.py`, shared with the
reflection detector (`reflection.py`, Step 3) and the native-delegation
detector (`native_delegation.py`, Step 4) — neither module's JCA/
reflection/native-loading-specific logic belongs in that shared engine.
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
    """`"AES/GCM/NoPadding"` -> (`"AES"`, mode=`"GCM"`, padding=`"NoPadding"`).
    A bare algorithm name (`"SHA-256"`, `"RC4"`) has no `/` and yields empty
    parameters — never invents a mode/padding that wasn't in the string."""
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


def _walk_method(instructions: tuple[Insn, ...], resolve_chain: ResolveChain) -> dict[int, _Site]:
    """Every crypto object a method creates, with the parameters its later calls set.

    One linear pass over the simulated stack (`flow.simulate`). The object a call
    returns is tagged with the instruction that made it, and the tag follows the value
    through `dup`, locals and arguments, so `kpg.initialize(2048)` finds the
    `getInstance("RSA")` it configures even when other code sits between them. What it
    cannot follow — the generator held in a field, or built in another method — simply
    leaves that site without a size; it never guesses one.
    """
    sites: dict[int, _Site] = {}
    constructed: dict[int, tuple[str, SiteParameters]] = {}  # parameter objects by `new` index
    tag_calls: dict[tuple[str, str], bool] = dict.fromkeys(CRYPTO_FACTORY_METHODS, False)
    tag_calls.update(dict.fromkeys(DEFAULT_ALGORITHM_FACTORIES, False))
    tag_calls.update(dict.fromkeys(INHERITING_CALLS, True))

    for idx, insn, stack_before in simulate(
        instructions,
        resolve_chain,
        tag_calls=tag_calls,
        tag_new=TRACKED_CLASSES,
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
    """Resolve JVM crypto call sites across every class parsed from one
    containment unit (e.g. every `.class` file in a `.jar`). `classes` must
    all come from the same unit — cross-class resolution looks up callees by
    internal class name across exactly this set, nothing wider."""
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
                _walk_method(method.instructions, resolve_chain).values(), key=lambda s: s.index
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
