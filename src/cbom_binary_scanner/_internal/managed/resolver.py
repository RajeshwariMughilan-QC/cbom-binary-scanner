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

from dataclasses import dataclass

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
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    ParsedClass,
    ParsedMethod,
)
from cbom_binary_scanner._internal.managed.flow import (
    ResolveChain,
    descriptor_params,
    find_argument_candidates,
    make_chain_resolver,
    simulate,
)

# (owner_internal_name, method_name) -> a short label for EvidenceRecord.operation.
# Only the `getInstance`-style JCA factory methods whose first argument is the
# algorithm/transformation string — the shape every finding here is anchored to.
_CRYPTO_FACTORY_METHODS: dict[tuple[str, str], str] = {
    ("javax/crypto/Cipher", "getInstance"): "cipher",
    ("javax/crypto/KeyGenerator", "getInstance"): "key_generation",
    ("javax/crypto/Mac", "getInstance"): "mac",
    ("javax/crypto/SecretKeyFactory", "getInstance"): "secret_key_factory",
    ("java/security/MessageDigest", "getInstance"): "message_digest",
    ("java/security/Signature", "getInstance"): "signature",
    ("java/security/KeyPairGenerator", "getInstance"): "keypair_generation",
    # DH/ECDH/XDH key exchange: the harvest-now-decrypt-later target, and
    # previously invisible in bytecode.
    ("javax/crypto/KeyAgreement", "getInstance"): "key_agreement",
    ("java/security/KeyFactory", "getInstance"): "key_factory",
    ("java/security/AlgorithmParameters", "getInstance"): "algorithm_parameters",
    ("java/security/cert/CertificateFactory", "getInstance"): "certificate_factory",
    ("javax/net/ssl/SSLContext", "getInstance"): "tls_context",
}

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


def _find_crypto_call_sites(
    instructions: tuple[Insn, ...], resolve_chain: ResolveChain
) -> list[tuple[Insn, tuple[str, ...]]]:
    hits: list[tuple[Insn, tuple[str, ...]]] = []
    for _idx, insn, stack_before in simulate(instructions, resolve_chain):
        if insn.kind is InsnKind.INVOKE and insn.member is not None:
            key = (insn.member.owner_internal_name, insn.member.member_name)
            if key in _CRYPTO_FACTORY_METHODS:
                argument_count = len(descriptor_params(insn.member.descriptor))
                # The algorithm/transformation string is always the first
                # argument of every real getInstance(...) overload — real
                # stack accounting finds it correctly regardless of what the
                # other arguments are or how many instructions they took to
                # build (see this module's docstring for the bug that
                # motivated dropping the old fixed-offset restriction).
                candidates = find_argument_candidates(stack_before, argument_count, 0)
                hits.append((insn, candidates))
    return hits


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
            hits = _find_crypto_call_sites(method.instructions, resolve_chain)
            for insn, candidates in hits:
                assert insn.member is not None  # guaranteed by _find_crypto_call_sites
                operation = _CRYPTO_FACTORY_METHODS[
                    (insn.member.owner_internal_name, insn.member.member_name)
                ]
                if not candidates:
                    coverage.append(
                        CoverageRecord(
                            CoverageFlag.UNRESOLVED_CRYPTO_CALLS,
                            detail=(
                                f"{parsed_class.this_class}.{method.name} -> "
                                f"{insn.member.owner_internal_name}."
                                f"{insn.member.member_name}"
                            ),
                        )
                    )
                    continue
                for value in candidates:
                    algorithm, parameters = _parse_jca_transformation(value)
                    evidence.append(
                        build_algorithm_evidence(
                            evidence_id=_next_id(id_counter),
                            artifact_path=artifact_path,
                            containment_chain=containment_chain,
                            location=Location(file=parsed_class.this_class, function=method.name),
                            algorithm=SpecificAlgorithm(name=algorithm),
                            evidence_type=EvidenceType.STATIC,
                            producer_module="M2",
                            producer_tier=tier,
                            confidence=score(tier, 0),
                            operation=operation,
                            parameters=parameters,
                            detection_method=f"jvm-bytecode:{operation}",
                            provider_internal=provider_internal,
                        )
                    )

    if not evidence:
        coverage.append(CoverageRecord(CoverageFlag.MANAGED_NO_CRYPTO_RESOLVED))

    return ManagedResolverResult(evidence=tuple(evidence), coverage=tuple(coverage))
