"""Shared bounded value-flow tracking for CIL (.NET IL) bytecode — the
.NET analog of `flow.py`, built the same way for the same reason: a real
per-opcode operand-stack simulation (`cil_opcodes.py`'s push/pop table)
locates a call's Nth argument correctly regardless of how the *other*
arguments were constructed, rather than guessing from a fixed
instruction offset.

CIL tokens reference metadata rows directly (a `call`/`callvirt` operand
names an exact MethodDef or MemberRef row) — unlike the JVM constant pool,
there's no need to re-resolve a `(owner, name, descriptor)` triple back to
a method by name, so the chain resolver below is keyed simply by
`(method_rid, depth)`.

**What this still cannot do, honestly** — carried forward unchanged from
`flow.py`, by direct instruction (see the .NET IL phase's design
discussion): branches (`br`/`brtrue`/`brfalse`/`switch`/comparison
branches) are not modeled as real control flow — instructions are walked
in flat program order, so a value merge that happens *directly on the
operand stack* across a branch resolves to whichever literal was last
pushed, not both. The local-slot case (`BranchMerged` in the real CIL
fixture: `string algo; if (x) algo = "AES"; else algo = "TripleDES";`)
*is* correctly handled, the same way `flow.py` handles it for locals:
argument- and local-variable slots persist independently of the operand
stack. Fixing the stack-resident case is real, separate, evidence-gated
future work (a proper CFG/basic-block construction), out of scope here.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping

from cbom_binary_scanner._internal.managed import cil_opcodes as op
from cbom_binary_scanner._internal.managed.cilfile import CilMemberRef, CilMethod, Insn, InsnKind

MAX_RESOLUTION_DEPTH = 3

ResolveChain = Callable[[CilMemberRef], tuple[str, ...]]

# A stack/slot entry is a tuple of distinct candidate literal values — empty
# means "opaque" (a real value is there, we just don't know what it is),
# never "no value" (every stack push produces exactly one entry).
StackEntry = tuple[str, ...]
_OPAQUE: StackEntry = ()

# Opcodes that pop a value and push the *same* tracked value back — the CIL
# analog of the JVM `checkcast` passthrough. `isinst` is deliberately
# excluded: unlike `castclass` (same value or throws), it can produce a
# `null` distinct from the original, so treating it as identity would be
# dishonest.
_PASSTHROUGH_OPCODES = frozenset({op.CASTCLASS, op.BOX, op.UNBOX_ANY})


# Non-literal values share the string-tuple representation, told apart by a NUL prefix no
# .NET string literal in a real assembly starts with (same scheme as `flow.py`): a constant
# `int`, an object created at instruction N, and a `byte[]` of known length.
_INT = "\x00i:"
_SITE = "\x00o:"
_ARRAY = "\x00a:"


def literals(entry: StackEntry) -> tuple[str, ...]:
    """The string literals in an entry, without the int/object/array tokens."""
    return tuple(v for v in entry if not v.startswith("\x00"))


def int_values_of(entry: StackEntry) -> tuple[int, ...]:
    return tuple(int(v[len(_INT) :]) for v in entry if v.startswith(_INT))


def site_ids_of(entry: StackEntry) -> tuple[int, ...]:
    return tuple(int(v[len(_SITE) :]) for v in entry if v.startswith(_SITE))


def array_lengths_of(entry: StackEntry) -> tuple[int, ...]:
    return tuple(int(v[len(_ARRAY) :]) for v in entry if v.startswith(_ARRAY))


def _union(a: StackEntry, b: StackEntry) -> StackEntry:
    if not a:
        return b
    if not b:
        return a
    return tuple(dict.fromkeys((*a, *b)))


def _merge_stacks(current: list[StackEntry], incoming: list[StackEntry]) -> list[StackEntry]:
    """The operand stack where two paths join; unequal depth means the simulation already
    desynced, so keep `current`."""
    if len(current) != len(incoming):
        return current
    return [_union(a, b) for a, b in zip(current, incoming, strict=True)]


def find_argument_candidates(
    stack_before_call: list[StackEntry], argument_count: int, argument_index: int
) -> StackEntry:
    """The string literals an argument may hold (see `find_argument_entry`)."""
    return literals(find_argument_entry(stack_before_call, argument_count, argument_index))


def find_argument_entry(
    stack_before_call: list[StackEntry], argument_count: int, argument_index: int
) -> StackEntry:
    """`stack_before_call` is the operand stack immediately before a call
    with `argument_count` arguments executes (top of stack last).
    Arguments occupy the top `argument_count` entries in left-to-right
    source order — `argument_index=0` is the first argument, matching
    real CIL evaluation order (identical convention to `flow.py`'s)."""
    if argument_index < 0 or argument_index >= argument_count:
        return _OPAQUE
    if len(stack_before_call) < argument_count:
        return _OPAQUE  # simulation desynced or method entry — nothing reliable to report
    return stack_before_call[-argument_count + argument_index]


def _apply_stack_shape_op(stack: list[StackEntry], opcode: int) -> bool:
    """CIL's only stack-*reordering* opcodes: `dup` and `pop` — a much
    smaller family than the JVM's, since CIL routes most of what the JVM
    does with stack tricks through its separate argument/local slot
    arrays instead. Returns `False` on underflow (malformed/hostile
    input, or the simulation has already desynced)."""
    if opcode == op.POP:
        if len(stack) < 1:
            return False
        stack.pop()
        return True
    if opcode == op.DUP:
        if len(stack) < 1:
            return False
        stack.append(stack[-1])
        return True
    return False


def simulate(
    instructions: tuple[Insn, ...],
    resolve_chain: ResolveChain,
    *,
    tag_calls: Mapping[tuple[str, str], bool] | None = None,
    tag_new: frozenset[str] = frozenset(),
    literal_calls: Mapping[tuple[str, str], str | None] | None = None,
    name_getter_owners: frozenset[str] = frozenset(),
) -> Iterator[tuple[int, Insn, list[StackEntry]]]:
    """Yields `(idx, insn, stack_before)` for every instruction —
    `stack_before` is the operand stack's tracked content immediately
    before `instructions[idx]` executes (top of stack last). Argument and
    local-variable slots are tracked in two separate tables (CIL, unlike
    the JVM, keeps a distinct slot array for each) so a `starg` can never
    be mistaken for a `stloc` writing the same numeric slot, or vice
    versa.

    Stops (the generator simply ends) at the first instruction whose
    stack effect can't be determined — an unresolved call target
    (`insn.member is None`), a genuine stack underflow, or an
    unrecognized opcode — never proceeding on state it can no longer
    trust. Everything already yielded before that point remains valid.

    `tag_calls` / `tag_new` track *objects* (see `flow.simulate`, which this mirrors): a
    call in `tag_calls` pushes a token naming instruction N as the object's origin (the
    flag says the result inherits its receiver's identity instead), as does a `newobj` of
    a type in `tag_new`. `literal_calls` makes a call's result a known string: a fixed
    one (`ECCurve.NamedCurves.nistP256` -> "nistP256") or, with `None`, its first
    argument passed through (`ECCurve.CreateFromFriendlyName("nistP256")`). Constant
    `int`s, `byte[]` lengths and forward branches (a join merges both arms) are always
    modelled.
    """
    stack: list[StackEntry] = []
    arg_candidates: dict[int, list[str]] = {}
    local_candidates: dict[int, list[str]] = {}
    tagged_calls = tag_calls or {}
    known_results = literal_calls or {}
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

        if insn.kind is InsnKind.LDC_I4 and insn.int_value is not None:
            stack.append((f"{_INT}{insn.int_value}",))
            continue
        if insn.opcode == op.NEWARR:
            if not stack:
                return
            count = int_values_of(stack.pop())
            stack.append(tuple(f"{_ARRAY}{n}" for n in count))
            continue

        if insn.kind is InsnKind.LDARG and insn.slot is not None:
            stack.append(tuple(arg_candidates.get(insn.slot, [])))
            continue
        if insn.kind is InsnKind.STARG and insn.slot is not None:
            value = stack.pop() if stack else _OPAQUE
            _accumulate(arg_candidates, insn.slot, value)
            continue
        if insn.kind is InsnKind.LDLOC and insn.slot is not None:
            stack.append(tuple(local_candidates.get(insn.slot, [])))
            continue
        if insn.kind is InsnKind.STLOC and insn.slot is not None:
            value = stack.pop() if stack else _OPAQUE
            _accumulate(local_candidates, insn.slot, value)
            continue
        if insn.kind is InsnKind.LDSTR:
            stack.append((insn.text,) if insn.text is not None else _OPAQUE)
            continue
        if insn.kind is InsnKind.RET:
            continue  # doesn't push; callers inspect stack_before at this yield
        if insn.kind is InsnKind.CALL:
            if insn.member is None:
                return  # unresolved call target (bad token, or a generic MethodSpec) — stop
            if insn.opcode == op.NEWOBJ:
                pops, pushes = op.newobj_stack_effect(insn.member.signature.param_count)
            else:
                pops, pushes = op.invoke_stack_effect(
                    has_this_receiver=insn.member.signature.has_this,
                    argument_count=insn.member.signature.param_count,
                    pushes_result=not insn.member.signature.returns_void,
                )
            if len(stack) < pops:
                return  # stack underflow — simulation has desynced, stop honestly
            key = (insn.member.owner_name, insn.member.name)
            has_receiver = insn.opcode != op.NEWOBJ and insn.member.signature.has_this
            receiver = stack[-pops] if has_receiver and pops else _OPAQUE
            first_argument = stack[-pops + (1 if has_receiver else 0)] if pops else _OPAQUE
            if pops:
                del stack[-pops:]
            if pushes:
                if insn.opcode == op.NEWOBJ:
                    # newobj's push is a fresh object, never a chased return value.
                    tagged = insn.member.owner_name in tag_new
                    stack.append((f"{_SITE}{idx}",) if tagged else _OPAQUE)
                elif insn.member.owner_name in name_getter_owners and key[1].startswith("get_"):
                    stack.append((key[1][len("get_") :],))  # the property's own name
                elif key in known_results:
                    fixed = known_results[key]
                    passthrough = literals(first_argument) if pops else ()
                    stack.append((fixed,) if fixed is not None else passthrough)
                elif key in tagged_calls:
                    if tagged_calls[key]:
                        stack.append(tuple(v for v in receiver if v.startswith(_SITE)))
                    else:
                        stack.append((f"{_SITE}{idx}",))
                else:
                    stack.append(resolve_chain(insn.member))
            continue
        if insn.opcode in op.STACK_SHAPE_OPCODES:
            if not _apply_stack_shape_op(stack, insn.opcode):
                return
            continue
        if insn.opcode in _PASSTHROUGH_OPCODES:
            if not stack:
                return  # underflow — malformed input
            continue
        if insn.opcode == op.LDSFLD:
            stack.append(_OPAQUE)  # field-constant resolution not implemented
            continue

        effect = op.fixed_stack_effect(insn.opcode)
        if effect is None:
            return  # calli, or an unassigned/unrecognized opcode — can't account further
        pops, pushes = effect
        if len(stack) < pops:
            return  # underflow — stop rather than guess
        if pops:
            del stack[-pops:]
        if pushes:
            stack.extend([_OPAQUE] * pushes)


def _accumulate(candidates: dict[int, list[str]], slot: int, value: StackEntry) -> None:
    if not value:
        return
    bucket = candidates.setdefault(slot, [])
    for candidate in value:
        if candidate not in bucket:
            bucket.append(candidate)


def return_literal_candidates(method: CilMethod, resolve_chain: ResolveChain) -> tuple[str, ...]:
    found: list[str] = []
    for _idx, insn, stack_before in simulate(method.instructions, resolve_chain):
        if insn.kind is InsnKind.RET and stack_before:
            for candidate in literals(stack_before[-1]):
                if candidate not in found:
                    found.append(candidate)
    return tuple(found)


def make_chain_resolver(methods_by_rid: dict[int, CilMethod]) -> ResolveChain:
    """A bounded (`MAX_RESOLUTION_DEPTH`-hop), memoized, cycle-guarded
    resolver for "what literal return value(s) does calling this method
    produce" — spanning every method captured from the same assembly.

    Memoized on `(method_rid, depth)`, not just `method_rid`, for the same
    reason as `flow.py`'s JVM resolver: a resolution computed with a
    larger remaining depth budget must never be reused for a call that
    should have been depth-constrained, or the bound is silently
    bypassed.
    """
    memo: dict[tuple[int, int], tuple[str, ...]] = {}
    visiting: set[int] = set()

    def resolve(member: CilMemberRef, depth: int) -> tuple[str, ...]:
        rid = member.method_rid
        if rid is None:
            return ()  # external target, or a bodyless MethodDef — nothing to chase
        if depth <= 0 or rid in visiting:
            return ()  # depth bound reached, or a call cycle — stop, don't guess
        memo_key = (rid, depth)
        if memo_key in memo:
            return memo[memo_key]
        method = methods_by_rid.get(rid)
        if method is None:
            memo[memo_key] = ()
            return ()
        visiting.add(rid)
        result = return_literal_candidates(method, lambda m: resolve(m, depth - 1))
        visiting.discard(rid)
        memo[memo_key] = result
        return result

    return lambda member: resolve(member, MAX_RESOLUTION_DEPTH)
