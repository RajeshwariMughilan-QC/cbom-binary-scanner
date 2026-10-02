"""Gap-closure roadmap Phase 1 — the Android DEX (Dalvik bytecode) crypto
call-site resolver, reflection detector, and native-delegation detector.

Built on `androguard` (Apache-2.0, in-process; see
docs/roadmap-v2-gap-closure.md Part 2) for DEX parsing and instruction
decoding — not a hand-rolled Dalvik opcode/flow engine mirroring `flow.py`.
That choice was verified, not assumed: a real fixture (`CryptoUsage.java`,
the exact source `managed/resolver.py`'s own tests use, compiled via
`javac`+`d8` into real Dalvik bytecode) was analyzed with androguard before
writing this module, to see what it resolves on its own:

- **Direct adjacency** (`const-string` immediately preceding a
  `getInstance`-style `invoke-static`) — trivially available from
  androguard's decoded instructions.
- **Static-final-field indirection** — `d8` itself constant-folds
  `Cipher.getInstance(SOME_STATIC_FINAL)` into a direct `const-string` at
  compile time. This shape collapses into direct adjacency for free; no
  separate field-resolution step exists or is needed here.
- **Divergent branches into a shared register** and **chained getters** —
  confirmed NOT resolved by androguard itself (its bundled decompiler
  leaves the call argument as an unresolved local/method-call in its
  pseudocode for both shapes). This module adds a small, linear
  register-candidate accumulator on top of androguard's decoded
  instructions for these two cases — not a full CFG/opcode engine.

**Why a linear accumulator is sufficient for divergent branches, with no
real control-flow graph.** `javac`/`d8` compile `if (x) { v = "A"; } else {
v = "B"; }` as two register-writing instructions that both execute, in
textual program order, *before* the single join-point read of `v` —
regardless of which branch actually runs at execution time. Accumulating
every `const-string` write into its target register's candidate list,
never overwriting, and reading that list at the point of use therefore
collects both `"A"` and `"B"` from one linear pass with no basic-block
graph needed. This is the exact same trick `flow.py`'s `slot_candidates`
already uses for the JVM side (see its module docstring) — translated to a
register machine where there is no separate stack/local-slot distinction
to begin with.

**Chained getters** (the argument is a same-class zero-arg method's return
value) resolve via a bounded (`_MAX_RESOLUTION_DEPTH`-hop), memoized,
cycle-guarded chase into the callee's own accumulated return-register
candidates — the direct Dalvik analogue of `flow.py`'s
`make_chain_resolver`, using androguard's `Analysis.get_method_analysis_by_name`
for the cross-class/cross-dex lookup (a multi-`classes.dex` APK's classes
all resolve through one shared `Analysis`, so this also correctly handles
multidex without special-casing it).

Reflective loads (`Class.forName`) and native delegation
(`System.loadLibrary`/`System.load`) reuse this exact same register
accumulator and are detected the same way `reflection.py`/
`native_delegation.py` detect their JVM equivalents, against Dalvik
instructions instead of JVM bytecode.

**Optional dependency.** `androguard` (the `android` extra) is not always
installed. Callers must check :func:`androguard_available` first and emit
`CoverageFlag.ANDROID_LIB_MISSING` rather than calling
:func:`analyze_dex_group` — mirrors `ingest/extract.py`'s
`importlib.util.find_spec("rpmfile")` degrade pattern for the same reason,
and this module never imports `androguard` at module scope so importing it
never fails just because the extra isn't installed.
"""

from __future__ import annotations

import importlib.util
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from cbom_binary_scanner._internal.cbom.crypto_registry import lookup
from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    AlgorithmFamily,
    CoverageFlag,
    CoverageRecord,
    CryptoParameters,
    EvidenceRecord,
    EvidenceType,
    FamilyOnlyTier,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    build_family_evidence,
)
from cbom_binary_scanner._internal.managed.dex_parameters import DexSite, walk_parameters
from cbom_binary_scanner._internal.managed.jca_parameters import (
    CRYPTO_FACTORY_METHODS,
    SiteParameters,
)

if TYPE_CHECKING:
    from androguard.core.analysis.analysis import Analysis, MethodAnalysis

# (owner Dalvik type descriptor, method name) -> EvidenceRecord.operation: the shared
# JCA factory table (`jca_parameters.py`, also what the JVM resolver uses) in Dalvik's
# `Lpkg/Class;` descriptor form. `KeyStore.getInstance("AndroidKeyStore")` is the
# Android-specific case it covers.
_CRYPTO_FACTORY_METHODS: dict[tuple[str, str], str] = {
    (f"L{owner};", name): operation for (owner, name), operation in CRYPTO_FACTORY_METHODS.items()
}

_CLASS_FOR_NAME = ("Ljava/lang/Class;", "forName")
_UNVERIFIED_REFLECTION_FAMILY = "reflective class load (target unresolved)"

_LOAD_METHODS = frozenset(
    {
        ("Ljava/lang/System;", "loadLibrary"),
        ("Ljava/lang/System;", "load"),
    }
)

_MAX_RESOLUTION_DEPTH = 3  # mirrors flow.py's MAX_RESOLUTION_DEPTH

# (owner Dalvik type descriptor, method name, method descriptor) -> resolved
# literal return-value candidates, bounded/memoized/cycle-guarded exactly
# like flow.py's ResolveChain.
ResolveChain = Callable[[str, str, str], tuple[str, ...]]

# Dalvik executable format, `access_flags` bit for ACC_NATIVE — a `native`
# method has no code_item body at all, the same real-world shape
# `native_delegation.py` detects for JVM classfiles.
_ACC_NATIVE = 0x100


def androguard_available() -> bool:
    return importlib.util.find_spec("androguard") is not None


def _parse_target(target: str) -> tuple[str, str, str]:
    """`"Lowner;->name(Ldesc;)Lret;"` -> `("Lowner;", "name",
    "(Ldesc;)Lret;")`."""
    owner, rest = target.split("->", 1)
    name, desc = rest.split("(", 1)
    return owner, name, "(" + desc


def _accumulate(bucket: dict[int, list[str]], register: int, values: tuple[str, ...]) -> None:
    if not values:
        return
    slot = bucket.setdefault(register, [])
    for value in values:
        if value not in slot:
            slot.append(value)


def _concat_candidates(
    rec: tuple[str, ...] | list[str], arg: tuple[str, ...] | list[str]
) -> tuple[str, ...]:
    if not rec or not arg:
        return ()
    res: list[str] = []
    for r in rec:
        for a in arg:
            combined = r + a
            if combined and combined not in res:
                res.append(combined)
    return tuple(res)


# JDK "Java Security Standard Algorithm Names" (Java SE 17), sections
# "Cipher Algorithm Modes" and "Cipher Algorithm Paddings".
_JDK_CIPHER_MODE_RE = re.compile(r"^(NONE|CBC|CCM|CFB\d*|CTR|CTS|ECB|GCM|KW|KWP|OFB\d*|PCBC)$")
_JDK_CIPHER_PADDING_RE = re.compile(
    r"^(NoPadding|ISO10126Padding|OAEPPadding|OAEPWith[\w-]+AndMGF1Padding"
    r"|PKCS1Padding|PKCS5Padding|SSL3Padding)$"
)
_JCA_COMPOSITE_RE = re.compile(r"^(\w+?)with(\w+)$")


def _is_recognized_jca_value(value: str) -> bool:
    """Whether a string *assembled by concatenation* names real cryptography.

    The walker's registers accumulate every value ever written to them (see
    the module docstring), so concatenating two registers yields their
    cartesian product — on real d8 output that produced "AESAES", "DESAES"
    and "RSARSA" next to the genuine "AES/CBC/PKCS5Padding". A literal
    const-string is reported as-is; only synthesized values must pass this
    check, and one that fails leaves the call site unresolved, never guessed.
    """
    parts = value.split("/")
    if len(parts) > 3 or not all(parts):
        return False
    algorithm = parts[0]
    composite = _JCA_COMPOSITE_RE.match(algorithm)
    known = lookup(algorithm) is not None or (
        composite is not None
        and lookup(composite.group(1)) is not None
        and lookup(composite.group(2)) is not None
    )
    if not known:
        return False
    if len(parts) > 1 and not _JDK_CIPHER_MODE_RE.match(parts[1]):
        return False
    return len(parts) < 3 or _JDK_CIPHER_PADDING_RE.match(parts[2]) is not None


@dataclass(frozen=True)
class _CryptoCallSite:
    class_name: str
    method_name: str
    operation: str
    candidates: tuple[str, ...]
    offset: int = -1  # the invoke's offset, which keys it to dex_parameters' site


@dataclass(frozen=True)
class _ReflectiveLoad:
    class_name: str
    method_name: str
    resolved: bool


@dataclass(frozen=True)
class DexNativeDelegation:
    class_name: str
    native_methods: tuple[str, ...]
    library_names: tuple[str, ...]
    has_unresolved_load_call: bool


@dataclass(frozen=True)
class _MethodWalkResult:
    crypto_hits: list[_CryptoCallSite]
    reflective_loads: list[_ReflectiveLoad]
    load_library_calls: list[str | None]
    return_candidates: list[str]


def _walk_method(
    class_name: str,
    method_analysis: MethodAnalysis,
    resolve_chain: ResolveChain,
) -> _MethodWalkResult:
    """One linear pass over a single Dalvik method's instructions — see the
    module docstring for why a linear register-candidate accumulator,
    without a real control-flow graph, is sufficient for every shape this
    module resolves."""
    result = _MethodWalkResult([], [], [], [])
    method = method_analysis.get_method()
    code = method.get_code()
    if code is None:
        return result
    method_name = method.get_name()

    register_candidates: dict[int, list[str]] = {}
    pending_result: tuple[str, ...] = ()
    synthesized: set[str] = set()  # values produced by concatenation, not read from the dex

    pc = 0  # byte offset of `ins`: the running sum of instruction lengths
    for ins in code.get_bc().get_instructions():
        pc_here = pc
        pc += int(ins.get_length())
        name = ins.get_name()
        operands = ins.get_operands(0)

        if name == "const-string":
            register = operands[0][1]
            value = operands[1][2]
            _accumulate(register_candidates, register, (value,))
            pending_result = ()
            continue

        if name.startswith("move-result"):
            register = operands[0][1]
            _accumulate(register_candidates, register, pending_result)
            pending_result = ()
            continue

        if name == "return-object":
            register = operands[0][1]
            for candidate in register_candidates.get(register, []):
                if candidate not in result.return_candidates:
                    result.return_candidates.append(candidate)
            pending_result = ()
            continue

        if name.startswith("invoke-"):
            *arg_operands, target_operand = operands
            owner, member_name, desc = _parse_target(target_operand[2])
            key = (owner, member_name)
            arg_registers = [operand[1] for operand in arg_operands]

            if key in _CRYPTO_FACTORY_METHODS and arg_registers:
                candidates = tuple(
                    c
                    for c in register_candidates.get(arg_registers[0], [])
                    if c not in synthesized or _is_recognized_jca_value(c)
                )
                result.crypto_hits.append(
                    _CryptoCallSite(
                        class_name=class_name,
                        method_name=method_name,
                        operation=_CRYPTO_FACTORY_METHODS[key],
                        candidates=candidates,
                        offset=pc_here,
                    )
                )
                pending_result = ()
                continue

            if key == _CLASS_FOR_NAME and arg_registers:
                candidates = tuple(register_candidates.get(arg_registers[0], []))
                result.reflective_loads.append(
                    _ReflectiveLoad(
                        class_name=class_name,
                        method_name=method_name,
                        resolved=bool(candidates),
                    )
                )
                pending_result = ()
                continue

            if key in _LOAD_METHODS and arg_registers:
                candidates = tuple(register_candidates.get(arg_registers[0], []))
                result.load_library_calls.append(candidates[0] if len(candidates) == 1 else None)
                pending_result = ()
                continue

            if owner in ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;") and arg_registers:
                vA = arg_registers[0]
                if member_name == "<init>":
                    if len(arg_registers) > 1:
                        arg_cands = register_candidates.get(arg_registers[1], [])
                        _accumulate(register_candidates, vA, tuple(arg_cands))
                    else:
                        _accumulate(register_candidates, vA, ("",))
                    pending_result = ()
                    continue
                if member_name == "append":
                    rec_cands = register_candidates.get(vA, [])
                    arg_cands = (
                        register_candidates.get(arg_registers[1], [])
                        if len(arg_registers) > 1
                        else []
                    )
                    concat = _concat_candidates(rec_cands, arg_cands)
                    synthesized.update(concat)
                    register_candidates[vA] = list(concat)
                    pending_result = concat
                    continue
                if member_name == "toString":
                    rec_cands = register_candidates.get(vA, [])
                    pending_result = tuple(rec_cands)
                    continue

            if owner == "Ljava/lang/String;" and arg_registers:
                if member_name == "concat" and len(arg_registers) > 1:
                    vA = arg_registers[0]
                    vB = arg_registers[1]
                    rec_cands = register_candidates.get(vA, [])
                    arg_cands = register_candidates.get(vB, [])
                    pending_result = _concat_candidates(rec_cands, arg_cands)
                    synthesized.update(pending_result)
                    continue
                if member_name == "valueOf":
                    arg_cands = register_candidates.get(arg_registers[0], [])
                    pending_result = tuple(arg_cands)
                    continue

            # Same-class/same-dex-group zero-argument getter chase — the
            # Dalvik analogue of flow.py's make_chain_resolver. Owner need
            # not be `class_name` (the resolver already scopes lookups to
            # this containment group's shared Analysis, mirroring the JVM
            # resolver's own cross-class-within-the-unit bound).
            pending_result = resolve_chain(owner, member_name, desc)
            continue

        pending_result = ()

    return result


def _make_chain_resolver(analysis: Analysis) -> ResolveChain:
    memo: dict[tuple[str, str, str, int], tuple[str, ...]] = {}
    visiting: set[tuple[str, str, str]] = set()

    def resolve(owner: str, name: str, desc: str, depth: int) -> tuple[str, ...]:
        cycle_key = (owner, name, desc)
        if depth <= 0 or cycle_key in visiting:
            return ()
        memo_key = (*cycle_key, depth)
        if memo_key in memo:
            return memo[memo_key]
        callee = analysis.get_method_analysis_by_name(owner, name, desc)
        if callee is None or callee.is_external():
            # Not in this containment group (a JDK/framework/library call,
            # e.g. `Object.<init>` or `PrintStream.println`) — can't chase
            # further, exactly like flow.py's "callee isn't in this
            # containment unit" case.
            memo[memo_key] = ()
            return ()
        visiting.add(cycle_key)
        walked = _walk_method(owner, callee, lambda o, n, d: resolve(o, n, d, depth - 1))
        visiting.discard(cycle_key)
        memo[memo_key] = tuple(walked.return_candidates)
        return memo[memo_key]

    return lambda owner, name, desc: resolve(owner, name, desc, _MAX_RESOLUTION_DEPTH)


def method_name_of(method_analysis: MethodAnalysis) -> str:
    return str(method_analysis.get_method().get_name())


def _is_native_method(method_analysis: MethodAnalysis) -> bool:
    return bool(method_analysis.get_method().access_flags & _ACC_NATIVE)


def _parse_jca_transformation(value: str) -> tuple[str, CryptoParameters]:
    parts = value.split("/")
    algorithm = parts[0]
    mode = parts[1] if len(parts) > 1 and parts[1] else None
    padding = parts[2] if len(parts) > 2 and parts[2] else None
    return algorithm, CryptoParameters(mode=mode, padding=padding)


@dataclass(frozen=True)
class DexResolverResult:
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]
    native_delegations: tuple[DexNativeDelegation, ...]


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"m2-dex-{counter[0]}"


def analyze_dex_group(
    dex_blobs: list[bytes],
    artifact_path: str,
    containment_chain: tuple[str, ...],
) -> DexResolverResult:
    """Resolve Android crypto call sites across every `classes.dex`/
    `classesN.dex` file from the same immediate containing archive (an APK's
    multidex files, most commonly), loaded into one shared androguard
    `Analysis` so cross-dex resolution works exactly like same-dex
    resolution — androguard's own design, not something this module builds
    itself. Callers must have already checked :func:`androguard_available`.
    """
    # Imported here, not at module scope, so this module remains importable
    # even when the optional `androguard` dependency isn't installed — see
    # the module docstring and `androguard_available`.
    from androguard.session import Session

    # An explicit in-memory session — never the shared global default
    # session a bare `androguard.misc.AnalyzeDex()` call would use (which
    # also defaults to writing a `androguard.db` SQLite file into the
    # current working directory). Fresh per call: no state bleeds between
    # unrelated artifacts scanned in the same process, and nothing is
    # written to disk for hostile input to exploit.
    session = Session(db_url="sqlite:///:memory:")
    analysis: Analysis | None = None
    for index, data in enumerate(dex_blobs):
        # Threading the same `Analysis` object through every `addDEX` call
        # (rather than one per file) is what makes multidex APKs resolve
        # cross-dex getter chains correctly — androguard's own accumulation
        # mechanism, not something this module builds itself.
        _digest, _dex, analysis = session.addDEX(f"classes{index or ''}.dex", data, dx=analysis)
    if analysis is None:
        return DexResolverResult(evidence=(), coverage=(), native_delegations=())

    resolve_chain = _make_chain_resolver(analysis)

    id_counter = [0]
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    delegations: list[DexNativeDelegation] = []

    for class_analysis in analysis.get_internal_classes():
        class_name = class_analysis.name
        native_methods: list[str] = []
        load_library_calls: list[str | None] = []

        for method_analysis in class_analysis.get_methods():
            if _is_native_method(method_analysis):
                native_methods.append(method_analysis.get_method().get_name())
                continue

            walked = _walk_method(class_name, method_analysis, resolve_chain)
            load_library_calls.extend(walked.load_library_calls)

            parameter_sites = walk_parameters(method_analysis)
            findings: list[tuple[int, str, tuple[str, ...], DexSite | None]] = []
            for hit in walked.crypto_hits:
                if not hit.candidates:
                    coverage.append(
                        CoverageRecord(
                            CoverageFlag.UNRESOLVED_CRYPTO_CALLS,
                            detail=f"{hit.class_name}.{hit.method_name} -> {hit.operation}",
                        )
                    )
                    continue
                findings.append(
                    (hit.offset, hit.operation, hit.candidates, parameter_sites.get(hit.offset))
                )
            # Objects that are findings in their own right (`new SecureRandom()`,
            # `new SecretKeySpec(...)`): found by the parameter pass, not by getInstance.
            for extra in parameter_sites.values():
                if extra.algorithms is not None:
                    findings.append((extra.offset, extra.operation, extra.algorithms, extra))
            for _offset, operation, candidates, site in sorted(findings, key=lambda f: f[0]):
                for value in candidates:
                    algorithm, parameters = _parse_jca_transformation(value)
                    found = site.parameters if site is not None else SiteParameters()
                    # One finding per distinct key size, as on the JVM side: RSA-1024 and
                    # RSA-4096 must stay different findings.
                    key_sizes: list[int | None] = list(found.key_sizes) or [None]
                    for key_size in key_sizes:
                        evidence.append(
                            build_algorithm_evidence(
                                evidence_id=_next_id(id_counter),
                                artifact_path=artifact_path,
                                containment_chain=containment_chain,
                                location=Location(
                                    file=class_name, function=method_name_of(method_analysis)
                                ),
                                algorithm=SpecificAlgorithm(name=algorithm),
                                evidence_type=EvidenceType.STATIC,
                                producer_module="M2",
                                producer_tier=SpecificAlgorithmTier.CALL_SITE,
                                confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
                                operation=operation,
                                parameters=replace(
                                    parameters,
                                    key_size=key_size,
                                    curve=found.curves[0] if found.curves else None,
                                ),
                                detection_method=f"dex-bytecode:{operation}",
                            )
                        )

            for load in walked.reflective_loads:
                if load.resolved:
                    continue
                evidence.append(
                    build_family_evidence(
                        evidence_id=_next_id(id_counter),
                        artifact_path=artifact_path,
                        containment_chain=containment_chain,
                        location=Location(file=load.class_name, function=load.method_name),
                        family=AlgorithmFamily(name=_UNVERIFIED_REFLECTION_FAMILY),
                        producer_module="M2",
                        producer_tier=FamilyOnlyTier.REFLECTION_UNVERIFIED,
                        confidence=score(FamilyOnlyTier.REFLECTION_UNVERIFIED, 0),
                        operation="reflective class load",
                        detection_method="dex-bytecode:class-forname",
                    )
                )

        if native_methods:
            library_names = tuple(sorted({name for name in load_library_calls if name is not None}))
            delegations.append(
                DexNativeDelegation(
                    class_name=class_name,
                    native_methods=tuple(native_methods),
                    library_names=library_names,
                    has_unresolved_load_call=any(name is None for name in load_library_calls),
                )
            )

    if not evidence:
        coverage.append(CoverageRecord(CoverageFlag.MANAGED_NO_CRYPTO_RESOLVED))

    return DexResolverResult(
        evidence=tuple(evidence), coverage=tuple(coverage), native_delegations=tuple(delegations)
    )
