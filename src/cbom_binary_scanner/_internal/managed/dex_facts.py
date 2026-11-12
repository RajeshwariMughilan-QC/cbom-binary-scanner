"""Facts for the call-site parameter rules from Dalvik bytecode (dossier 0023).

The Dalvik counterpart of `jvm_facts.py`, on the register dataflow of `dex_parameters.py`
(`_Pass`: a write replaces a register, values join at block merges). The same watched calls and
tags as the JVM side, so an APK and a `.jar` give the same facts for the same source, and the
same `jvm` rules read both. `address` is the call's bytecode offset in its method; `site` and
`receiver` are creating offsets.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cbom_binary_scanner._internal.managed.dex_parameters import (
    _MAX_PASSES,
    _SITE,
    _arg,
    _internal,
    _join,
    _parse_target,
    _Pass,
    _register,
    _Registers,
)
from cbom_binary_scanner._internal.managed.flow import descriptor_params
from cbom_binary_scanner._internal.managed.jca_parameters import BUILDER_CLASSES, Arg
from cbom_binary_scanner._internal.managed.jvm_facts import _tags, watched

if TYPE_CHECKING:
    from androguard.core.analysis.analysis import MethodAnalysis

Fact = dict[str, object]


def _values(arg: Arg) -> list[dict[str, object]]:
    out: list[dict[str, object]] = [{"str": s} for s in arg.strings]
    return (
        out
        + [{"int": n} for n in arg.ints]
        + [{"len": n} for n in arg.array_lengths]
        + [{"site": n} for n in arg.sites]
        + [{"sym": f} for f in arg.static_fields]  # a static field: dossier 0033
    )


class _FactPass(_Pass):
    """`_Pass`'s register transfer, recording a fact per watched call instead of sites."""

    def __init__(self, caller: str) -> None:
        super().__init__()
        self.caller = caller
        self.facts: list[Fact] = []
        self.calls, self.made = _tags()
        self.names = watched()

    def _step(
        self,
        ins: Any,
        offset: int,
        name: str,
        operands: list[Any],
        regs: _Registers,
        pending: frozenset[str],
        *,
        record: bool,
    ) -> frozenset[str]:
        if name == "new-instance":
            register = _register(operands[0])
            if register is not None:
                owner = _internal(str(operands[1][2]))
                regs[register] = (
                    frozenset({f"{_SITE}{offset}"}) if owner in self.made else frozenset()
                )
            return frozenset()
        return super()._step(ins, offset, name, operands, regs, pending, record=record)

    def _invoke(
        self, ins: Any, offset: int, operands: list[Any], regs: _Registers, *, record: bool
    ) -> frozenset[str]:
        *arg_operands, target_operand = operands
        owner, name, descriptor = _parse_target(str(target_operand[2]))
        registers = [r for r in (_register(o) for o in arg_operands) if r is not None]
        is_static = name != "<init>" and ins.get_name().startswith("invoke-static")
        receiver = (
            frozenset() if is_static or not registers else regs.get(registers[0], frozenset())
        )
        params = descriptor_params(descriptor)
        # A long / double argument takes two registers; skip the second of each pair.
        arg_registers = registers if is_static else registers[1:]
        positions, index = [], 0
        for param in params:
            positions.append(arg_registers[index] if index < len(arg_registers) else None)
            index += 2 if param in ("J", "D") else 1
        arguments = [_arg(regs.get(r, frozenset())) if r is not None else Arg() for r in positions]
        receivers = list(_arg(receiver).sites)
        callee = f"{owner}.{name}"
        if record and callee in self.names:
            fact: Fact = {
                "caller": self.caller,
                "callee": callee,
                "address": str(offset),
                "receiver": receivers,
                "args": [_values(a) for a in arguments],
            }
            if name == "<init>":
                fact["site"] = receivers
            elif self.calls.get((owner, name)) is False and not descriptor.endswith(")V"):
                fact["site"] = [offset]
            self.facts.append(fact)
        if name == "<init>":
            return frozenset()
        inherits = self.calls.get((owner, name))
        if inherits is None and owner in BUILDER_CLASSES:
            inherits = True
        if inherits:
            return frozenset(f"{_SITE}{s}" for s in receivers)
        if inherits is False and not descriptor.endswith(")V"):
            return frozenset({f"{_SITE}{offset}"})
        return frozenset()


def dex_method_facts(class_name: str, method_analysis: MethodAnalysis) -> list[Fact]:
    """Facts for one method (`class_name` as androguard spells it, `Lcom/acme/C;`)."""
    caller = f"{_internal(class_name)}.{method_analysis.get_method().get_name()}"
    try:
        blocks = sorted(method_analysis.basic_blocks.get(), key=lambda b: b.get_start())
    except Exception:
        return []
    if not blocks:
        return []
    by_start = {b.get_start(): b for b in blocks}
    successors = {b.get_start(): [n[1] for n in b.get_next() if n[1] in by_start] for b in blocks}
    states: dict[int, _Registers] = {blocks[0].get_start(): {}}
    engine = _FactPass(caller)
    try:
        for _ in range(_MAX_PASSES):
            changed = False
            for block in blocks:
                incoming = states.get(block.get_start())
                if incoming is None:
                    continue
                outgoing = engine.run_block(
                    block.get_instructions(), block.get_start(), incoming, record=False
                )
                for successor in successors[block.get_start()]:
                    before = states.get(successor)
                    after = outgoing if before is None else _join(before, outgoing)
                    if after != before:
                        states[successor] = after
                        changed = True
            if not changed:
                break
        for block in blocks:
            incoming = states.get(block.get_start())
            if incoming is not None:
                engine.run_block(block.get_instructions(), block.get_start(), incoming, record=True)
    except Exception:
        return engine.facts
    return engine.facts
