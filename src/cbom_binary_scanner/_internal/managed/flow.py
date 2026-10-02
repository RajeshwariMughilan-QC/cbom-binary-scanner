"""Shared bounded value-flow tracking for JVM bytecode — the generic engine
behind the crypto-call-site resolver (`resolver.py`, Step 2), the reflection
detector (`reflection.py`, Step 3), and the native-delegation detector
(`native_delegation.py`, Step 4). Neither module is JCA-specific here: this
module only knows how to answer "what literal string value(s) could this
instruction have produced", by simulating the JVM operand stack (and local
variable slots) through a method, one linear forward pass, and chasing
same-/cross-class method calls to a bounded depth.

See docs/decisions/0004-managed-code-resolver-evidence.md for the real
BouncyCastle jar findings that grounded the original (pre-stack-simulation)
design, and the "Step 2 validation" addendum for the real bug — a
`getInstance(algorithm, "BC")` two-argument overload misattributing the
provider name as the algorithm — that motivated *this* rewrite from a fixed
backward-instruction-offset heuristic to genuine stack simulation.

**Why simulate the real operand stack, not just count instructions back.**
A fixed offset ("the algorithm argument is always N instructions before the
call") only works for call shapes simple enough to enumerate in advance —
it breaks the moment a *different* argument's construction takes a variable
number of instructions (e.g. `getInstance(algorithm, new SomeProvider())`:
`new`, `dup`, `invokespecial <init>` sit between the algorithm literal and
the call, at a width that depends on the constructor, not a fixed count).
Tracking real stack depth — using a per-opcode push/pop table
(`jvm_opcodes.py`) plus real `dup`/`swap`/`pop` semantics — locates
"argument 0" correctly regardless of how the *other* arguments were built,
because depth accounting handles it automatically; nothing about the
argument-location logic needs to know or care what shape the other
arguments take.

**What this still cannot do, honestly.** Bytecode branches (`if`/`goto`)
are not modeled as real control flow here — instructions are walked in
flat program order, which means a value merge that happens *directly on
the operand stack* across a branch (e.g. `foo(cond ? "A" : "B")` compiled
inline, no intermediate local variable) resolves to whichever literal was
last pushed in program order, not both. This is not a regression from the
resolver's previous design — the old fixed-offset heuristic had exactly the
same blind spot, since it also never modeled real control flow — but it is
a real, stated limitation, distinct from the divergent-branch-into-a-local-
slot case (`ADR 0004` finding #4), which *is* correctly handled: local
variable slots persist independently of the operand stack, so `if (x) { v =
"A"; } else { v = "B"; }` followed by one read of `v` still collects both
candidates correctly (see `test_resolver.py`'s
`test_divergent_branch_reports_both_candidates`). Solving the stack-resident
case properly would require real basic-block/control-flow-graph
construction (tracking branch targets and merging multiple predecessors'
stack states at join points) — a materially bigger step than this module
takes on, and not required by anything found in the real BouncyCastle jar
validation.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    MemberRef,
    ParsedMethod,
)

MAX_RESOLUTION_DEPTH = 3

ResolveChain = Callable[[MemberRef], tuple[str, ...]]

# A stack/local-slot entry is a tuple of distinct candidate literal values —
# empty means "opaque" (a real value is there, we just don't know what it
# is), never "no value" (every stack push produces exactly one entry).
StackEntry = tuple[str, ...]
_OPAQUE: StackEntry = ()


def _concat_candidates(rec: StackEntry, arg: StackEntry) -> StackEntry:
    if not rec or not arg:
        return _OPAQUE
    res: list[str] = []
    for r in rec:
        for a in arg:
            combined = r + a
            if combined and combined not in res:
                res.append(combined)
    return tuple(res)


def descriptor_params(descriptor: str) -> list[str]:
    """Parse a JVM method descriptor's parameter list into field descriptors
    (e.g. `"(Ljava/lang/String;I)V"` -> `["Ljava/lang/String;", "I"]`)."""
    if not descriptor.startswith("("):
        return []
    body = descriptor[1 : descriptor.index(")")]
    params = []
    i = 0
    while i < len(body):
        start = i
        while body[i] == "[":
            i += 1
        if body[i] == "L":
            semicolon = body.index(";", i)
            params.append(body[start : semicolon + 1])
            i = semicolon + 1
        else:
            params.append(body[start : i + 1])
            i += 1
    return params


def descriptor_returns_void(descriptor: str) -> bool:
    return descriptor.endswith(")V")


def find_argument_candidates(
    stack_before_call: list[StackEntry], argument_count: int, argument_index: int
) -> StackEntry:
    """`stack_before_call` is the operand stack immediately before a call
    with `argument_count` arguments executes (top of stack last). Arguments
    occupy the top `argument_count` entries, in left-to-right source order —
    `argument_index=0` is the first argument (pushed earliest, so it sits
    deepest among the argument entries), matching real JVM evaluation
    order."""
    if argument_index < 0 or argument_index >= argument_count:
        return _OPAQUE
    if len(stack_before_call) < argument_count:
        return _OPAQUE  # simulation desynced or method entry — nothing reliable to report
    return stack_before_call[-argument_count + argument_index]


def _apply_stack_shape_op(stack: list[StackEntry], opcode: int) -> bool:
    """`pop`/`pop2`/`dup`/`dup_x1`/`dup_x2`/`dup2`/`dup2_x1`/`dup2_x2`/`swap`
    genuinely rearrange stack entries rather than just changing depth by a
    fixed amount — real semantics per JVM Spec §6.5, applied directly to our
    tracked entries so a value's origin survives a `dup` the way real
    execution carries it (e.g. the `new`+`dup`+`invokespecial <init>`
    object-construction idiom). `dup2`/`dup2_x1`/`dup2_x2` assume their
    operands are two category-1 values (this project's logical-value model
    doesn't distinguish category width) — the far more common real shape for
    reference-typed values, which is all this project ever resolves.
    Returns `False` on stack underflow (malformed/hostile input, or the
    simulation has already desynced) — the caller stops simulating this
    method entirely rather than proceed on bad state."""
    if opcode == op.POP:
        if len(stack) < 1:
            return False
        stack.pop()
        return True
    if opcode == op.POP2:
        if len(stack) < 2:
            return False
        del stack[-2:]
        return True
    if opcode == op.DUP:
        if len(stack) < 1:
            return False
        stack.append(stack[-1])
        return True
    if opcode == op.DUP_X1:
        if len(stack) < 2:
            return False
        stack.insert(len(stack) - 2, stack[-1])
        return True
    if opcode == op.DUP_X2:
        if len(stack) < 3:
            return False
        stack.insert(len(stack) - 3, stack[-1])
        return True
    if opcode == op.DUP2:
        if len(stack) < 2:
            return False
        stack.extend(stack[-2:])
        return True
    if opcode == op.DUP2_X1:
        if len(stack) < 3:
            return False
        pair = stack[-2:]
        pos = len(stack) - 3
        stack[pos:pos] = pair
        return True
    if opcode == op.DUP2_X2:
        if len(stack) < 4:
            return False
        pair = stack[-2:]
        pos = len(stack) - 4
        stack[pos:pos] = pair
        return True
    if opcode == op.SWAP:
        if len(stack) < 2:
            return False
        stack[-1], stack[-2] = stack[-2], stack[-1]
        return True
    return False


def simulate(
    instructions: tuple[Insn, ...], resolve_chain: ResolveChain
) -> Iterator[tuple[int, Insn, list[StackEntry]]]:
    """Yields `(idx, insn, stack_before)` for every instruction —
    `stack_before` is the operand stack's tracked content immediately before
    `instructions[idx]` executes (top of stack last). Also tracks local
    variable slots internally (an `astore` pops the top entry and folds its
    candidates into that slot; an `aload` pushes a copy of the slot's
    accumulated candidates) so callers never need to reason about locals
    separately from the stack.

    Stops (the generator simply ends) at the first instruction whose stack
    effect can't be determined, or whose real stack-manipulation semantics
    can't be safely applied (an unresolvable constant-pool reference, a
    genuine stack underflow) — never proceeds on state it can no longer
    trust. Everything already yielded before that point remains valid;
    nothing after it is analyzed.
    """
    stack: list[StackEntry] = []
    slot_candidates: dict[int, list[str]] = {}

    for idx, insn in enumerate(instructions):
        yield idx, insn, list(stack)

        if insn.kind is InsnKind.ALOAD and insn.slot is not None:
            stack.append(tuple(slot_candidates.get(insn.slot, [])))
            continue
        if insn.kind is InsnKind.ASTORE and insn.slot is not None:
            value = stack.pop() if stack else _OPAQUE
            if value:
                bucket = slot_candidates.setdefault(insn.slot, [])
                for candidate in value:
                    if candidate not in bucket:
                        bucket.append(candidate)
            continue
        if insn.kind is InsnKind.LDC_STRING and insn.text is not None:
            stack.append((insn.text,))
            continue
        if insn.kind is InsnKind.NEW:
            if insn.text in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
                stack.append(("",))
            else:
                stack.append(_OPAQUE)
            continue
        if insn.kind is InsnKind.GETSTATIC:
            stack.append(_OPAQUE)  # field-constant resolution not yet implemented
            continue
        if insn.kind is InsnKind.ARETURN:
            continue  # doesn't push; callers inspect stack_before at this yield
        if insn.kind is InsnKind.INVOKE and insn.member is not None:
            has_receiver = insn.opcode != op.INVOKESTATIC
            arg_count = len(descriptor_params(insn.member.descriptor))
            pops = arg_count + (1 if has_receiver else 0)
            if len(stack) < pops:
                return  # stack underflow — simulation has desynced, stop honestly

            owner = insn.member.owner_internal_name
            name = insn.member.member_name

            if owner in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
                if name == "<init>":
                    arg_candidates = stack[-pops + 1] if arg_count >= 1 else ("",)
                    del stack[-pops:]
                    if stack and (stack[-1] == _OPAQUE or stack[-1] == ("",)):
                        stack[-1] = arg_candidates
                    continue
                if name == "append":
                    rec = stack[-pops]
                    arg = stack[-pops + 1] if arg_count >= 1 else _OPAQUE
                    concatenated = _concat_candidates(rec, arg)
                    del stack[-pops:]
                    stack.append(concatenated)
                    continue
                if name == "toString":
                    rec = stack[-pops]
                    del stack[-pops:]
                    stack.append(rec)
                    continue
            elif owner == "java/lang/String":
                if name == "concat" and arg_count == 1:
                    rec = stack[-pops]
                    arg = stack[-pops + 1]
                    concatenated = _concat_candidates(rec, arg)
                    del stack[-pops:]
                    stack.append(concatenated)
                    continue
                # Static, so its one argument is the top of the stack — not
                # `stack[-pops + 1]`, which for a static call is `stack[0]`.
                # Only the Object overload passes a string through unchanged.
                if (
                    name == "valueOf"
                    and insn.member.descriptor == "(Ljava/lang/Object;)Ljava/lang/String;"
                ):
                    arg = stack[-1]
                    del stack[-pops:]
                    stack.append(arg)
                    continue

            if pops:
                del stack[-pops:]
            if not descriptor_returns_void(insn.member.descriptor):
                stack.append(resolve_chain(insn.member))
            continue
        if insn.kind is InsnKind.INVOKEDYNAMIC and insn.member is not None:
            # javac 9+ compiles every `"a" + b` and every lambda to this. Its
            # descriptor fixes the stack effect (no receiver); the produced
            # value is chosen at run time, so it is opaque — but the rest of
            # the method stays analyzable, which stopping here would not.
            pops = len(descriptor_params(insn.member.descriptor))
            if len(stack) < pops:
                return
            if pops:
                del stack[-pops:]
            if not descriptor_returns_void(insn.member.descriptor):
                stack.append(_OPAQUE)
            continue
        if insn.opcode in op.STACK_SHAPE_OPCODES:
            if not _apply_stack_shape_op(stack, insn.opcode):
                return
            continue
        if insn.opcode == op.CHECKCAST:
            # Pops objectref, pushes the *same* objectref (JVM Spec §6.5) —
            # a true passthrough for our value-tracking purposes: `(Foo)
            # someChainedCall()` must not silently lose the value being
            # cast just because a cast sits between it and its use. Net
            # effect on tracked content is identity, so this is a no-op.
            if not stack:
                return  # underflow — malformed input
            continue

        effect = (
            insn.stack_effect
            if insn.stack_effect is not None
            else op.fixed_stack_effect(insn.opcode)
        )
        if effect is None:
            return  # unresolvable invokedynamic, or a truncated wide/multianewarray
        pops, pushes = effect
        if len(stack) < pops:
            return  # underflow — stop rather than guess
        if pops:
            del stack[-pops:]
        if pushes:
            stack.extend([_OPAQUE] * pushes)


def return_literal_candidates(method: ParsedMethod, resolve_chain: ResolveChain) -> tuple[str, ...]:
    literals: list[str] = []
    for _idx, insn, stack_before in simulate(method.instructions, resolve_chain):
        if insn.kind is InsnKind.ARETURN and stack_before:
            for candidate in stack_before[-1]:
                if candidate not in literals:
                    literals.append(candidate)
    return tuple(literals)


def make_chain_resolver(
    methods_by_class: dict[str, dict[tuple[str, str], ParsedMethod]],
) -> ResolveChain:
    """A bounded (`MAX_RESOLUTION_DEPTH`-hop), memoized, cycle-guarded
    resolver for "what literal return value(s) does calling this method
    produce" — spanning every class parsed from the same containment unit (a
    real cross-class resolver, not same-class-only).

    Every method in the containment unit is scanned independently for its
    own call sites of interest, each with its own fresh depth budget —
    resolving a chain found while scanning one method's body is a legitimate,
    separate query from resolving that same callee while scanning a
    different method's body, and must not be conflated. The memo is
    therefore keyed on `(member, depth)`, not just `member`: caching only by
    member would let a resolution computed with a larger remaining budget
    (from scanning some unrelated method) get reused for a call that should
    have been depth-constrained, silently bypassing the bound.
    """
    memo: dict[tuple[str, str, str, int], tuple[str, ...]] = {}
    visiting: set[tuple[str, str, str]] = set()

    def resolve(member: MemberRef, depth: int) -> tuple[str, ...]:
        cycle_key = (member.owner_internal_name, member.member_name, member.descriptor)
        if depth <= 0 or cycle_key in visiting:
            return ()  # depth bound reached, or a call cycle — stop, don't guess
        memo_key = (*cycle_key, depth)
        if memo_key in memo:
            return memo[memo_key]
        method = methods_by_class.get(member.owner_internal_name, {}).get(
            (member.member_name, member.descriptor)
        )
        if method is None:
            memo[memo_key] = ()  # callee isn't in this containment unit — can't chase further
            return ()
        visiting.add(cycle_key)
        result = return_literal_candidates(method, lambda m: resolve(m, depth - 1))
        visiting.discard(cycle_key)
        memo[memo_key] = result
        return result

    return lambda member: resolve(member, MAX_RESOLUTION_DEPTH)
