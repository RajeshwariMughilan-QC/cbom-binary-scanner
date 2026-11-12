"""Bounded value-flow tracking for JVM bytecode.

Shared by `resolver.py`, `reflection.py` and `native_delegation.py`.
Answers "which literal strings could this instruction produce" by simulating
the operand stack and local slots in one forward pass, and following method
calls to a bounded depth.

Why stack simulation: a fixed "N instructions back" offset breaks when
another argument takes variable instructions to build
(`getInstance(algorithm, new SomeProvider())`). Tracking real depth with
`jvm_opcodes.py`'s push/pop table and real `dup`/`swap`/`pop` finds
argument 0 regardless. This fixed a bug where the provider name was taken
as the algorithm (ADR 0004, Step 2 addendum).

Limitation: branches are walked in program order, so `foo(c ? "A" : "B")`
merged on the stack gives only the last literal. Merges through a local
(`if (x) v = "A"; else v = "B";`) give both
(`test_divergent_branch_reports_both_candidates`). Fixing the stack case
needs a CFG; no real jar has needed it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping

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


# Non-literal values share the string-tuple representation, told apart by a NUL
# prefix no Java string literal in a real class file starts with: a constant `int`,
# an object created at instruction N of this method (a JCA factory result, or a
# tracked `new`), and a `byte[]` of known length. The resolver reads them back with
# the helpers below; every consumer that wants strings goes through `literals`.
_INT = "\x00i:"
_SITE = "\x00o:"
_ARRAY = "\x00a:"
# A static field read (`getstatic`): an enum constant or a library constant passed as an
# argument (`SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256`, `JWSAlgorithm.RS256`; dossier 0033).
_FIELD = "\x00f:"
_MAX_CONCAT_RESULTS = 16


def is_token(value: str) -> bool:
    return value.startswith("\x00")


def literals(entry: StackEntry) -> tuple[str, ...]:
    """The string literals in an entry, without the int/object/array tokens."""
    return tuple(v for v in entry if not is_token(v))


def int_values_of(entry: StackEntry) -> tuple[int, ...]:
    return tuple(int(v[len(_INT) :]) for v in entry if v.startswith(_INT))


def site_ids_of(entry: StackEntry) -> tuple[int, ...]:
    return tuple(int(v[len(_SITE) :]) for v in entry if v.startswith(_SITE))


def static_fields_of(entry: StackEntry) -> tuple[str, ...]:
    """`owner/Class.FIELD` of each static field the value may be."""
    return tuple(v[len(_FIELD) :] for v in entry if v.startswith(_FIELD))


def array_lengths_of(entry: StackEntry) -> tuple[int, ...]:
    return tuple(int(v[len(_ARRAY) :]) for v in entry if v.startswith(_ARRAY))


def _as_text(entry: StackEntry) -> StackEntry:
    """What an entry adds to a string concat: its literals, or a known `int` as digits.

    Anything else is opaque."""
    out: list[str] = []
    for value in entry:
        if value.startswith(_INT):
            out.append(value[len(_INT) :])
        elif is_token(value):
            return _OPAQUE
        else:
            out.append(value)
    return tuple(dict.fromkeys(out))


def _expand_recipe(recipe: str, arguments: list[StackEntry]) -> StackEntry:
    """Evaluate an `invokedynamic` concat recipe (`\x01` = next argument).

    Opaque if any argument is, or if results would exceed `_MAX_CONCAT_RESULTS`."""
    results = [""]
    remaining = iter(arguments)
    for char in recipe:
        if char != "\x01":
            results = [r + char for r in results]
            continue
        values = _as_text(next(remaining, _OPAQUE))
        if not values:
            return _OPAQUE
        results = [r + v for r in results for v in values]
        if len(results) > _MAX_CONCAT_RESULTS:
            return _OPAQUE
    return tuple(dict.fromkeys(results))


def _union(a: StackEntry, b: StackEntry) -> StackEntry:
    """Candidates from two paths. An opaque side adds nothing, so the known side survives."""
    if not a:
        return b
    if not b:
        return a
    return tuple(dict.fromkeys((*a, *b)))


def _merge_stacks(current: list[StackEntry], incoming: list[StackEntry]) -> list[StackEntry]:
    """Operand stack at a join. Unequal depth means the simulation desynced, so keep `current`."""
    if len(current) != len(incoming):
        return current
    return [_union(a, b) for a, b in zip(current, incoming, strict=True)]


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
    """Parameter types from a method descriptor.

    `"(Ljava/lang/String;I)V"` -> `["Ljava/lang/String;", "I"]`."""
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
    """The string literals an argument may hold (see `find_argument_entry`)."""
    return literals(find_argument_entry(stack_before_call, argument_count, argument_index))


def find_argument_entry(
    stack_before_call: list[StackEntry], argument_count: int, argument_index: int
) -> StackEntry:
    """Stack entry for argument `argument_index` of a call taking `argument_count` arguments.

    `stack_before_call` has the top last; arguments are the top entries in source order."""
    if argument_index < 0 or argument_index >= argument_count:
        return _OPAQUE
    if len(stack_before_call) < argument_count:
        return _OPAQUE  # simulation desynced or method entry — nothing reliable to report
    return stack_before_call[-argument_count + argument_index]


def _apply_stack_shape_op(stack: list[StackEntry], opcode: int) -> bool:
    """Apply `pop`, `pop2`, `dup*` or `swap` to the tracked stack (JVM Spec §6.5).

    Values keep their origin through `dup` (e.g. `new`/`dup`/`invokespecial`).
    `dup2*` assume two category-1 values. Returns False on underflow, and the
    caller stops simulating the method."""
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
    instructions: tuple[Insn, ...],
    resolve_chain: ResolveChain,
    *,
    tag_calls: Mapping[tuple[str, str], bool] | None = None,
    tag_new: frozenset[str] = frozenset(),
    inherit_owners: frozenset[str] = frozenset(),
) -> Iterator[tuple[int, Insn, list[StackEntry]]]:
    """Yield `(idx, insn, stack_before)` for each instruction (top of stack last).

    Local slots are tracked too: `astore` folds the top entry into a slot,
    `aload` pushes the slot's candidates. Stops at the first instruction whose
    effect is unknown or cannot be applied; earlier yields stay valid.

    Object tracking:
    - `tag_calls` (`(owner, name)` -> inherits receiver's tag) and `tag_new`:
      results are tagged with the creating instruction. Tags survive `dup`,
      locals and argument passing, so `initialize(1024)` links to its
      `getInstance("RSA")`.
    - Constant `int`s and `byte[]` lengths are always tracked.
    With the defaults, behaviour is unchanged for other callers.
    """
    stack: list[StackEntry] = []
    slot_candidates: dict[int, list[str]] = {}
    int_slots: dict[int, list[str]] = {}
    tagged_calls = tag_calls or {}
    # Forward branches: the stack each jump target will see, so a value built on both arms
    # of `flag ? a : b` is reported as both rather than whichever arm came last in the
    # bytecode. Backward jumps (loops) are not followed; the loop body sees the stack it
    # was entered with, which for javac's statement-level loops is the same.
    pending: dict[int, list[StackEntry]] = {}
    reachable = True

    for idx, insn in enumerate(instructions):
        if idx:
            previous = instructions[idx - 1]
            for target in previous.branch_targets:
                if target > previous.offset:
                    pending[target] = (
                        _merge_stacks(pending[target], stack) if target in pending else list(stack)
                    )
            reachable = not previous.ends_flow
        joined = pending.pop(insn.offset, None)
        if joined is not None:
            stack = _merge_stacks(stack, joined) if reachable else joined
            reachable = True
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
        if insn.kind is InsnKind.INT_CONST and insn.int_value is not None:
            stack.append((f"{_INT}{insn.int_value}",))
            continue
        if insn.kind is InsnKind.ISTORE and insn.slot is not None:
            value = stack.pop() if stack else _OPAQUE
            bucket = int_slots.setdefault(insn.slot, [])
            for candidate in value:
                if candidate not in bucket:
                    bucket.append(candidate)
            continue
        if insn.kind is InsnKind.ILOAD and insn.slot is not None:
            stack.append(tuple(int_slots.get(insn.slot, [])))
            continue
        if insn.opcode == op.NEWARRAY:
            if not stack:
                return
            count = int_values_of(stack.pop())
            stack.append(tuple(f"{_ARRAY}{n}" for n in count))
            continue
        if insn.kind is InsnKind.NEW:
            if insn.text in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
                stack.append(("",))
            elif insn.text in tag_new:
                stack.append((f"{_SITE}{idx}",))
            else:
                stack.append(_OPAQUE)
            continue
        if insn.kind is InsnKind.GETSTATIC:
            member = insn.member
            stack.append(
                (f"{_FIELD}{member.owner_internal_name}.{member.member_name}",)
                if member is not None
                else _OPAQUE
            )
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
                    arg = _as_text(stack[-pops + 1]) if arg_count >= 1 else _OPAQUE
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

            receiver = stack[-pops] if has_receiver else _OPAQUE
            if pops:
                del stack[-pops:]
            if not descriptor_returns_void(insn.member.descriptor):
                inherits = tagged_calls.get((owner, name))
                if inherits is None and owner in inherit_owners:
                    inherits = True  # a builder's chained call returns the builder
                if inherits is None:
                    stack.append(resolve_chain(insn.member))
                elif inherits:
                    stack.append(tuple(v for v in receiver if v.startswith(_SITE)))
                else:
                    stack.append((f"{_SITE}{idx}",))
            continue
        if insn.kind is InsnKind.INVOKEDYNAMIC and insn.member is not None:
            # javac 9+ compiles every `"a" + b` and every lambda to this. Its
            # descriptor fixes the stack effect (no receiver); the produced
            # value is chosen at run time, so it is opaque — but the rest of
            # the method stays analyzable, which stopping here would not.
            pops = len(descriptor_params(insn.member.descriptor))
            if len(stack) < pops:
                return
            arguments = stack[len(stack) - pops :] if pops else []
            if pops:
                del stack[-pops:]
            if not descriptor_returns_void(insn.member.descriptor):
                if insn.concat_recipe is not None:
                    stack.append(_expand_recipe(insn.concat_recipe, arguments))
                else:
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
    found: list[str] = []
    for _idx, insn, stack_before in simulate(method.instructions, resolve_chain):
        if insn.kind is InsnKind.ARETURN and stack_before:
            for candidate in literals(stack_before[-1]):
                if candidate not in found:
                    found.append(candidate)
    return tuple(found)


def make_chain_resolver(
    methods_by_class: dict[str, dict[tuple[str, str], ParsedMethod]],
) -> ResolveChain:
    """Bounded, memoized, cycle-guarded resolver for a method's literal return values.

    Spans every class in one containment unit, up to `MAX_RESOLUTION_DEPTH` hops.
    Each scanned method gets its own depth budget, so the memo key is
    `(member, depth)`; keying on member alone could bypass the bound.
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
