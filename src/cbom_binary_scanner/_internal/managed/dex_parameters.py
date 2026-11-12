"""Key sizes, curves and key provenance for Dalvik methods.

`dex_resolver.py` accumulates every value a register ever held. That is fine
for algorithm names but wrong for sizes: `d8` reuses registers, so two
generators would each get both sizes.

So this runs forward dataflow over androguard's basic blocks: a write
replaces a register's value, and values are unioned only at joins.
`if (strong) bits = 3072; else bits = 2048` gives both; separate generators
keep their own sizes.

Call meanings come from `jca_parameters.py` (shared with the JVM side).
Values are tagged strings as in `flow.py`: int constants, objects by creating
instruction, and `byte[]` lengths.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from cbom_binary_scanner._internal.managed.flow import descriptor_params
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

if TYPE_CHECKING:
    from androguard.core.analysis.analysis import MethodAnalysis

_INT = "\x00i:"
_SITE = "\x00o:"
_ARRAY = "\x00a:"
_FIELD = "\x00f:"  # a static field `owner/Class.NAME` (flow.py's marker too)
_STRINGS = "\x00s[]"  # this register holds a String[]; its other values are the elements
_STRING_ARRAY_TYPE = "[Ljava/lang/String;"
_STRING = "Ljava/lang/String;"
_SPEC_PARAMETER = "Ljava/security/spec/AlgorithmParameterSpec;"
_MAX_PASSES = 6  # a join-heavy method converges in two or three; bounded against hostile code

_Registers = dict[int, frozenset[str]]

# Instructions whose first register operand is *read* (or that write nothing), so the
# generic "an unrecognised instruction clobbers its destination" rule must skip them.
_NO_DESTINATION_PREFIXES = (
    "invoke",
    "return",
    "if-",
    "goto",
    "iput",
    "aput",
    "sput",
    "throw",
    "monitor",
    "packed-switch",
    "sparse-switch",
    "fill-array-data",
    "nop",
    "check-cast",
)


@dataclass
class DexSite:
    """A crypto object created in a method, and the parameters later calls gave it."""

    offset: int
    operation: str
    # None for a `getInstance` site: its algorithm string is read by dex_resolver's own
    # accumulator, which this module only supplies the parameters for.
    algorithms: tuple[str, ...] | None
    parameters: SiteParameters = field(default_factory=SiteParameters)


def _internal(descriptor: str) -> str:
    """`Ljava/security/KeyPair;` -> `java/security/KeyPair`."""
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1]
    return descriptor


def _parse_target(target: str) -> tuple[str, str, str]:
    owner, rest = target.split("->", 1)
    name, desc = rest.split("(", 1)
    # androguard prints a space between parameter types: `(I Ljava/security/Key;)V`.
    return _internal(owner), name, "(" + desc.replace(" ", "")


def _arg(values: frozenset[str]) -> Arg:
    ordered = sorted(values)
    return Arg(
        strings=tuple(v for v in ordered if not v.startswith("\x00")),
        ints=tuple(int(v[len(_INT) :]) for v in ordered if v.startswith(_INT)),
        array_lengths=tuple(int(v[len(_ARRAY) :]) for v in ordered if v.startswith(_ARRAY)),
        sites=tuple(int(v[len(_SITE) :]) for v in ordered if v.startswith(_SITE)),
        static_fields=tuple(v[len(_FIELD) :] for v in ordered if v.startswith(_FIELD)),
    )


def _register(operand: Any) -> int | None:
    return int(operand[1]) if operand[0].name == "REGISTER" else None


def _join(a: _Registers, b: _Registers) -> _Registers:
    merged = dict(a)
    for register, values in b.items():
        merged[register] = merged.get(register, frozenset()) | values
    return merged


class _Pass:
    """One dataflow transfer over a method; `record` switches on site collection."""

    def __init__(self) -> None:
        self.sites: dict[int, DexSite] = {}
        self.constructed: dict[int, SiteParameters] = {}

    def run_block(
        self, instructions: Any, start: int, registers: _Registers, *, record: bool
    ) -> _Registers:
        regs = dict(registers)
        pending: frozenset[str] = frozenset()
        offset = start  # androguard instructions carry no offset: it is the running length
        for ins in instructions:
            name = ins.get_name()
            operands = ins.get_operands(0)
            pending = self._step(ins, offset, name, operands, regs, pending, record=record)
            offset += int(ins.get_length())
        return regs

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
        if name == "const-string":
            register = _register(operands[0])
            if register is not None:
                regs[register] = frozenset({str(operands[1][2])})
            return frozenset()
        if name.startswith("const") and len(operands) >= 2 and operands[1][0].name == "LITERAL":
            register = _register(operands[0])
            if register is not None:
                # androguard (>= 4.1.4) already applies `const/high16`'s `<< 16` (and the wide
                # form's `<< 48`) to the literal: shifting it again made 1 << 16 read as 1 << 32.
                value = int(operands[1][1])
                regs[register] = frozenset({f"{_INT}{value}"})
            return frozenset()
        if name == "sget-object" and len(operands) >= 2:
            # `sget-object vA, Lowner;->NAME Ltype;`: the register holds that static field (an
            # enum constant passed on, as `SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256`).
            register = _register(operands[0])
            if register is not None:
                target = str(operands[1][2]).split(" ", 1)[0]
                owner, _, field_name = target.partition("->")
                regs[register] = (
                    frozenset({f"{_FIELD}{_internal(owner)}.{field_name}"})
                    if field_name
                    else frozenset()
                )
            return frozenset()
        if name.startswith("move-result"):
            register = _register(operands[0])
            if register is not None:
                regs[register] = pending
            return frozenset()
        if name.startswith("move") and len(operands) >= 2:
            dest, source = _register(operands[0]), _register(operands[1])
            if dest is not None and source is not None:
                regs[dest] = regs.get(source, frozenset())
            return frozenset()
        if name == "new-instance":
            register = _register(operands[0])
            if register is not None:
                owner = _internal(str(operands[1][2]))
                regs[register] = (
                    frozenset({f"{_SITE}{offset}"}) if owner in TRACKED_CLASSES else frozenset()
                )
            return frozenset()
        if name == "new-array" and len(operands) >= 3:
            dest, size = _register(operands[0]), _register(operands[1])
            if dest is not None and size is not None and str(operands[2][2]) == "[B":
                lengths = _arg(regs.get(size, frozenset())).ints
                regs[dest] = frozenset(f"{_ARRAY}{n}" for n in lengths)
            elif dest is not None and str(operands[2][2]) == _STRING_ARRAY_TYPE:
                regs[dest] = frozenset({_STRINGS})  # its elements arrive by aput-object
            elif dest is not None:
                regs[dest] = frozenset()
            return frozenset()
        if name == "aput-object" and len(operands) >= 2:
            # `aput-object vElem, vArray, vIndex`: a String[] (a varargs `setBlockModes("GCM")`)
            # holds the strings stored in it -- its values are theirs.
            source, array = _register(operands[0]), _register(operands[1])
            if (
                source is not None
                and array is not None
                and _STRINGS in regs.get(array, frozenset())
            ):
                elements = {v for v in regs.get(source, frozenset()) if not v.startswith("\x00")}
                regs[array] = regs[array] | elements
            return frozenset()
        if name.startswith("filled-new-array") and operands:
            # `filled-new-array {v1, v2}, [Ljava/lang/String;` then move-result-object: the array
            # of those registers' strings (what d8 emits for a short varargs call).
            if str(operands[-1][2]) != _STRING_ARRAY_TYPE:
                return frozenset()
            elements = {
                v
                for operand in operands[:-1]
                if (r := _register(operand)) is not None
                for v in regs.get(r, frozenset())
                if not v.startswith("\x00")
            }
            return frozenset({_STRINGS, *elements})
        if name.startswith("invoke-"):
            return self._invoke(ins, offset, operands, regs, record=record)
        if not name.startswith(_NO_DESTINATION_PREFIXES) and operands:
            register = _register(operands[0])
            if register is not None:
                regs[register] = frozenset()  # some other write: its value is unknown
        return frozenset()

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
        args_regs = registers if is_static else registers[1:]
        params = descriptor_params(descriptor)
        arguments = [_arg(regs.get(r, frozenset())) for r in args_regs[: len(params)]]
        key = (owner, name)
        receivers = _arg(receiver).sites

        if key in CRYPTO_FACTORY_METHODS and params and params[0] == _STRING:
            if record:
                self.sites[offset] = DexSite(offset, CRYPTO_FACTORY_METHODS[key], None)
            return frozenset({f"{_SITE}{offset}"})
        if key in DEFAULT_ALGORITHM_FACTORIES:
            operation, algorithm = DEFAULT_ALGORITHM_FACTORIES[key]
            if record:
                self.sites[offset] = DexSite(offset, operation, (algorithm,))
            return frozenset({f"{_SITE}{offset}"})
        if name == "<init>" and owner in TRACKED_CLASSES:
            if record:
                for site_id in receivers:
                    if owner in PARAMETER_SPECS or owner in BUILDER_CLASSES:
                        self.constructed[site_id] = spec_parameters(owner, arguments)
                        continue
                    algorithms: tuple[str, ...] = ("SecureRandom",)
                    found = SiteParameters()
                    if owner == "javax/crypto/spec/SecretKeySpec":
                        algorithms = secret_key_spec_algorithm(arguments)
                        found = spec_parameters(owner, arguments)
                    if algorithms:
                        self.sites[site_id] = DexSite(
                            site_id, CONSTRUCTED_FINDINGS[owner], algorithms, found
                        )
            return frozenset()
        if record:
            self._apply_parameter_call(key, params, arguments, receivers)
        if key in INHERITING_CALLS or owner in BUILDER_CLASSES:
            return frozenset(f"{_SITE}{s}" for s in receivers)
        return frozenset()

    def _apply_parameter_call(
        self,
        key: tuple[str, str],
        params: list[str],
        arguments: list[Arg],
        receivers: tuple[int, ...],
    ) -> None:
        targets = [self.sites[r] for r in receivers if r in self.sites]
        if key[0] in BUILDER_CLASSES and params:
            for site_id in receivers:
                if site_id not in self.constructed:
                    continue
                builder = self.constructed[site_id]
                if key[1] in BUILDER_SIZE_METHODS and params[0] == "I":
                    builder.add_size(*arguments[0].ints)
                elif key[1] in BUILDER_SPEC_METHODS:
                    for spec_id in arguments[0].sites:
                        if spec_id in self.constructed:
                            builder.absorb(self.constructed[spec_id])
        elif key in SIZE_OR_SPEC_CALLS and params:
            if params[0] == "I":
                for site in targets:
                    site.parameters.add_size(*arguments[0].ints)
            elif params[0] == _SPEC_PARAMETER:
                for spec_id in arguments[0].sites:
                    if spec_id in self.constructed:
                        for site in targets:
                            site.parameters.absorb(self.constructed[spec_id])
        elif key in SPEC_TO_RECEIVER_CALLS and params:
            for spec_id in arguments[0].sites:
                if spec_id in self.constructed:
                    for site in targets:
                        site.parameters.absorb(self.constructed[spec_id])
        elif key in KEY_CONSUMER_CALLS:
            for position, param in enumerate(params):
                if param not in KEY_TYPES or position >= len(arguments):
                    continue
                for origin in arguments[position].sites:
                    if origin in self.sites:
                        for site in targets:
                            if site.offset != origin:
                                site.parameters.absorb(self.sites[origin].parameters)


def walk_parameters(method_analysis: MethodAnalysis) -> dict[int, DexSite]:
    """Crypto objects created in `method_analysis`, by creating offset, with sizes and curves.

    Empty for a method with no code. An unreadable block ends the pass; never raises."""
    try:
        blocks = sorted(method_analysis.basic_blocks.get(), key=lambda b: b.get_start())
    except Exception:
        return {}
    if not blocks:
        return {}
    by_start = {b.get_start(): b for b in blocks}
    successors = {b.get_start(): [n[1] for n in b.get_next() if n[1] in by_start] for b in blocks}
    entry = blocks[0].get_start()
    states: dict[int, _Registers] = {entry: {}}
    engine = _Pass()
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
        return engine.sites
    return engine.sites
