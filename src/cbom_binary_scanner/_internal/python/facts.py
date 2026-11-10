"""Call facts from Python bytecode, in the shape the bytecode rules path reads (dossier 0024).

The Python counterpart of `managed/jvm_facts.py` / `managed/cil_facts.py`: a stack simulation
over each code object of one module, one fact per call whose callee resolves to a dotted name:

    {"caller": "app.crypto:make_key", "module": "app.crypto",
     "callee": "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
     "address": "34", "line": 12, "receiver": [], "site": [17],
     "args": [], "kwargs": {"public_exponent": [{"int": 65537}], "key_size": [{"int": 2048}]}}

- `callee`: resolved through `IMPORT_NAME` / `IMPORT_FROM` / `LOAD_ATTR` chains (aliases,
  `from x import y`, relative imports against the module's package). A method called on an
  object a call made is `<maker>.<method>` with the maker's site in `receiver`
  (`ctx = ssl.SSLContext(...); ctx.set_ciphers(...)` -> `ssl.SSLContext.set_ciphers`, as the
  JVM facts name `Cipher.init` with its `getInstance` site).
- `args` are the positional arguments, `kwargs` the keyword ones (`KW_NAMES` / `CALL_KW` /
  `CALL_FUNCTION_KW` / 3.0-3.5 keyword pairs), each a list of what is known: `{"str"}`,
  `{"int"}`, `{"bool"}`, `{"float"}`, `{"none"}`, `{"len"}` (a bytes constant's length),
  `{"tuple": [...]}`, `{"name"}` (a dotted constant: `Crypto.Cipher.AES.MODE_GCM`),
  `{"site"}` + `{"call"}` (an object a call in the same code object made). Nothing else is
  inferred: an argument computed at run time is an empty list. `*args` / `**kwargs` calls are
  flagged `"unpacked": true`.
- Attribute stores (`ctx.minimum_version = ssl.TLSVersion.TLSv1_2`) are facts with
  `"kind": "store"` and callee `<owner>.<attr>=`, the value as the one argument.
- Values reach a call through the stack, a local stored exactly once in that code object, or a
  module global stored once (or always with the same value) at module level and never
  rebound with `global`. Branches merge by position; where incoming stacks disagree the slot
  is unknown, where their depths disagree the stack is dropped.

By default a fact is written for every call whose callee's root is an import; `watched`
narrows (or widens) that to the rules' names.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from cbom_binary_scanner._internal.python.disasm import (
    Instruction,
    const_of,
    instructions,
    jump_target,
    line_of_offsets,
    name_of,
)
from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.marshal_reader import CodeObject
from cbom_binary_scanner._internal.python.opcodes import opcode_table
from cbom_binary_scanner._internal.python.tables_generated import COMMON_CONSTANTS

Fact = dict[str, object]
Version = tuple[int, int]

CO_OPTIMIZED = 0x1


# --- abstract values ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Value:
    pass


@dataclass(frozen=True)
class Unknown(Value):
    pass


@dataclass(frozen=True)
class Null(Value):
    """The NULL a call shape pushes beside a callable (3.11+), or `LOAD_METHOD`'s."""


@dataclass(frozen=True)
class Const(Value):
    value: object
    type_name: str  # keeps 1, 1.0 and True apart when stacks are merged


@dataclass(frozen=True)
class Ref(Value):
    """A dotted name: a module, a name imported from one, or an attribute chain on either.
    `origin` is "import", "builtin" (an unbound global) or "module" (defined in this module);
    `site` is set when the root is an object a call made."""

    name: str
    origin: str
    site: int | None = None


@dataclass(frozen=True)
class Result(Value):
    callee: str
    site: int
    origin: str


@dataclass(frozen=True)
class Seq(Value):
    items: tuple[Value, ...]


@dataclass(frozen=True)
class SelfOf(Value):
    """The receiver a method load pushes after the method."""

    of: Value


@dataclass(frozen=True)
class BuildClass(Value):
    pass


UNKNOWN = Unknown()
NULL = Null()


def const(value: object) -> Const:
    return Const(value, type(value).__name__)


def attribute(value: Value, attr: str) -> Value:
    if isinstance(value, Ref):
        return Ref(f"{value.name}.{attr}", value.origin, value.site)
    if isinstance(value, Result):
        return Ref(f"{value.callee}.{attr}", value.origin, value.site)
    return UNKNOWN


def _const_values(value: object) -> list[dict[str, object]]:
    if isinstance(value, bool):
        return [{"bool": value}]
    if isinstance(value, int):
        return [{"int": value}]
    if isinstance(value, str):
        return [{"str": value}]
    if isinstance(value, bytes):
        return [{"len": len(value)}]
    if isinstance(value, float):
        return [{"float": value}]
    if value is None:
        return [{"none": True}]
    if isinstance(value, tuple | frozenset):
        items = sorted(value, key=repr) if isinstance(value, frozenset) else value
        return [{"tuple": [_const_values(v) for v in items]}]
    return []


def values(value: Value) -> list[dict[str, object]]:
    """What a fact records for one argument (see the module docstring)."""
    if isinstance(value, Const):
        return _const_values(value.value)
    if isinstance(value, Ref):
        out: list[dict[str, object]] = [{"name": value.name}]
        return out + ([{"site": value.site}] if value.site is not None else [])
    if isinstance(value, Result):
        return [{"site": value.site}, {"call": value.callee}]
    if isinstance(value, Seq):
        return [{"tuple": [values(v) for v in value.items]}]
    return []


# --- the module context ------------------------------------------------------------------------


@dataclass
class _Module:
    name: str
    is_package: bool
    version: Version
    watched: Callable[[str], bool] | None
    stored_anywhere: set[str]
    bindings: dict[str, Value]

    def absolute(self, name: str, level: int) -> str | None:
        """`from ..x import y` in module `a.b.c` -> `a.x`."""
        if level <= 0:
            return name
        parts = self.name.split(".") if self.name else []
        if not self.is_package:
            parts = parts[:-1]
        drop = level - 1
        if drop >= len(parts):  # beyond the top-level package
            return None
        parts = parts[: len(parts) - drop]
        return ".".join([*parts, name] if name else parts)

    def global_value(self, name: str) -> Value:
        if name in self.bindings:
            return self.bindings[name]
        if name in self.stored_anywhere:
            return UNKNOWN
        return Ref(name, "builtin")


def _is_terminator(name: str) -> bool:
    return name in {
        "RETURN_VALUE",
        "RETURN_CONST",
        "RAISE_VARARGS",
        "RERAISE",
        "JUMP_FORWARD",
        "JUMP_ABSOLUTE",
        "JUMP_BACKWARD",
        "JUMP_BACKWARD_NO_INTERRUPT",
        "JUMP",
        "JUMP_NO_INTERRUPT",
    }


# Opcodes with a fixed effect on the stack whose results the facts do not need: pops, pushes.
_FIXED: dict[str, tuple[int, int]] = {
    "NOP": (0, 0),
    "RESUME": (0, 0),
    "RESUME_CHECK": (0, 0),
    "CACHE": (0, 0),
    "EXTENDED_ARG": (0, 0),
    "PRECALL": (0, 0),
    "NOT_TAKEN": (0, 0),
    "MAKE_CELL": (0, 0),
    "COPY_FREE_VARS": (0, 0),
    "SETUP_ANNOTATIONS": (0, 0),
    "INTERPRETER_EXIT": (1, 0),
    "POP_TOP": (1, 0),
    "POP_ITER": (1, 0),
    "GEN_START": (1, 0),
    "RETURN_GENERATOR": (0, 1),
    "LOAD_ASSERTION_ERROR": (0, 1),
    "LOAD_LOCALS": (0, 1),
    "LOAD_DEREF": (0, 1),
    "LOAD_CLASSDEREF": (0, 1),
    "LOAD_CLOSURE": (0, 1),
    "LOAD_FROM_DICT_OR_DEREF": (1, 1),
    "LOAD_FROM_DICT_OR_GLOBALS": (1, 1),
    "UNARY_POSITIVE": (1, 1),
    "UNARY_NEGATIVE": (1, 1),
    "UNARY_NOT": (1, 1),
    "UNARY_INVERT": (1, 1),
    "GET_ITER": (1, 1),
    "GET_YIELD_FROM_ITER": (1, 1),
    "TO_BOOL": (1, 1),
    "FORMAT_SIMPLE": (1, 1),
    "CONVERT_VALUE": (1, 1),
    "CALL_INTRINSIC_1": (1, 1),
    "LIST_TO_TUPLE": (1, 1),
    "YIELD_VALUE": (1, 1),
    "GET_AWAITABLE": (1, 1),
    "GET_LEN": (0, 1),
    "COMPARE_OP": (2, 1),
    "IS_OP": (2, 1),
    "CONTAINS_OP": (2, 1),
    "BINARY_OP": (2, 1),
    "BINARY_SUBSCR": (2, 1),
    "FORMAT_WITH_SPEC": (2, 1),
    "CALL_INTRINSIC_2": (2, 1),
    "BINARY_SLICE": (3, 1),
    "STORE_SUBSCR": (3, 0),
    "STORE_SLICE": (4, 0),
    "DELETE_SUBSCR": (2, 0),
    "DELETE_ATTR": (1, 0),
    "DELETE_NAME": (0, 0),
    "DELETE_GLOBAL": (0, 0),
    "DELETE_FAST": (0, 0),
    "DELETE_DEREF": (0, 0),
    "STORE_DEREF": (1, 0),
    "MAP_ADD": (2, 0),
    "PRINT_EXPR": (1, 0),
    "SET_FUNCTION_ATTRIBUTE": (2, 1),
    "BEFORE_WITH": (1, 2),
    "BEFORE_ASYNC_WITH": (1, 2),
    "PUSH_EXC_INFO": (1, 2),
    "CHECK_EXC_MATCH": (2, 2),
    "LOAD_SPECIAL": (1, 2),
}
_FIXED_PREFIXES = ("BINARY_", "INPLACE_")
_POP_ARG_PUSH_ONE = {"BUILD_SET", "BUILD_STRING", "BUILD_SLICE", "BUILD_INTERPOLATION"}
_POP_ONE = {"LIST_APPEND", "SET_ADD", "LIST_EXTEND", "SET_UPDATE", "DICT_UPDATE", "DICT_MERGE"}


@dataclass
class _Incoming:
    states: list[list[Value] | None]  # None: an unknown stack (handler, unmodelled jump)


# Builtins that run or import code chosen at run time: no static graph sees through them
# (Python reference, "Built-in Functions": eval, exec, compile, __import__).
_DYNAMIC_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
# Calls whose target is named by an argument (its position): constant -> resolvable.
_DYNAMIC_BY_NAME = {"getattr": 1, "importlib.import_module": 0}


class _Walker:
    def __init__(self, module: _Module, code: CodeObject, caller: str, top: bool) -> None:
        self.m = module
        self.code = code
        self.caller = caller
        self.top = top  # the module's own code: its names are the module's globals
        self.table = opcode_table(code.version)
        self.insns = instructions(code)
        try:
            self.lines = line_of_offsets(code)
        except PythonFormatError:
            self.lines = {}
        self.local_stores: Counter[int] = Counter()
        self.name_stores: Counter[str] = Counter()
        self._count_stores()
        self.locals: dict[int, Value] = {}
        self.names: dict[str, Value] = {}
        self.name_values: dict[str, list[Value]] = {}
        self.stack: list[Value] = []
        self.kwnames: tuple[str, ...] | None = None
        self.facts: list[Fact] = []
        # For reachability (python/reach.py, dossier 0027): every resolved name this code loads
        # (a call or a reference: a callback is reached as surely as a call), every attribute
        # name it loads (a method on an object of unknown type: matched by name, as CHA does),
        # and the dynamic features that defeat a static graph.
        self.refs: set[str] = set()
        self.attrs: set[str] = set()
        self.opaque: set[str] = set()

    def base_name(self, insn: Instruction) -> str:
        return self.table.names.get(self.table.base(insn.opcode), insn.name)

    def _count_stores(self) -> None:
        for insn in self.insns:
            name = self.base_name(insn)
            arg = insn.arg or 0
            if name in {"STORE_FAST", "DELETE_FAST", "STORE_FAST_MAYBE_NULL"}:
                self.local_stores[arg] += 1
            elif name == "STORE_FAST_LOAD_FAST":
                self.local_stores[arg >> 4] += 1
            elif name == "STORE_FAST_STORE_FAST":
                self.local_stores[arg >> 4] += 1
                self.local_stores[arg & 15] += 1
            elif name in {"STORE_NAME", "DELETE_NAME"}:
                self.name_stores[name_of(self.code, insn)] += 1

    # --- stack helpers ------------------------------------------------------------------------

    def pop(self) -> Value:
        return self.stack.pop() if self.stack else UNKNOWN

    def popn(self, n: int) -> list[Value]:
        out = [self.pop() for _ in range(n)]
        out.reverse()
        return out

    def push(self, value: Value) -> None:
        if isinstance(value, Ref):
            if value.origin in ("module", "import"):
                self.refs.add(value.name)
            elif value.origin == "builtin" and value.name in _DYNAMIC_BUILTINS:
                self.opaque.add(f"{value.name}()")
        self.stack.append(value)

    def peek(self, depth: int) -> Value:
        return self.stack[-depth] if 0 < depth <= len(self.stack) else UNKNOWN

    # --- names --------------------------------------------------------------------------------

    def load_name(self, name: str) -> Value:
        """`LOAD_NAME`: this code's own names first (module or class body), then globals."""
        if name in self.names:
            return self.names[name]
        if self.name_stores[name]:
            return UNKNOWN
        if self.top:
            return UNKNOWN if name in self.m.stored_anywhere else Ref(name, "builtin")
        return self.m.global_value(name)

    def store_name(self, name: str, value: Value) -> None:
        self.name_values.setdefault(name, []).append(value)
        if self.name_stores[name] == 1:
            self.names[name] = value

    def store_local(self, index: int, value: Value) -> None:
        if self.local_stores[index] == 1:
            self.locals[index] = value

    # --- the pass -----------------------------------------------------------------------------

    def run(self) -> list[Fact]:
        incoming: dict[int, _Incoming] = {}
        reachable = True
        for insn in self.insns:
            if insn.offset in incoming:
                states = incoming[insn.offset].states
                if reachable:
                    states = [list(self.stack), *states]
                self.stack = _merge(states)
            elif not reachable:
                self.stack = []
            name = self.base_name(insn)
            target = jump_target(self.code, insn)
            if target is not None:
                reachable = self.jump(insn, name, target, incoming)
                continue
            self.step(insn, name)
            reachable = not _is_terminator(name)
        return self.facts

    def jump(
        self, insn: Instruction, name: str, target: int, incoming: dict[int, _Incoming]
    ) -> bool:
        """Apply a jump; record the stack its target receives; True if it can fall through."""
        to_target: list[Value] | None
        falls = True
        if name in {
            "JUMP_FORWARD",
            "JUMP_ABSOLUTE",
            "JUMP_BACKWARD",
            "JUMP_BACKWARD_NO_INTERRUPT",
            "JUMP",
            "JUMP_NO_INTERRUPT",
        }:
            to_target, falls = list(self.stack), False
        elif name.startswith("POP_JUMP"):
            self.pop()
            to_target = list(self.stack)
        elif name in {"JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP"}:
            to_target = list(self.stack)
            self.pop()
        elif name in {"JUMP_IF_TRUE", "JUMP_IF_FALSE"} and self.code.version < (3, 1):
            to_target = list(self.stack)
        elif name == "FOR_ITER":
            to_target = list(self.stack[:-1]) if self.code.version < (3, 12) else None
            self.push(UNKNOWN)
        elif name in {"SETUP_FINALLY", "SETUP_EXCEPT", "SETUP_LOOP"}:
            to_target = None
        elif name in {"SETUP_WITH", "SETUP_ASYNC_WITH"}:
            to_target = None
            self.pop()
            self.push(UNKNOWN)
            self.push(UNKNOWN)
        else:  # SEND, END_ASYNC_FOR, ...: not modelled
            to_target = None
            self.stack = []
        if target > insn.offset:
            incoming.setdefault(target, _Incoming([])).states.append(to_target)
        return falls

    def step(self, insn: Instruction, name: str) -> None:
        v = self.code.version
        arg = insn.arg or 0
        if name in _FIXED:
            pops, pushes = _FIXED[name]
            self.popn(pops)
            for _ in range(pushes):
                self.push(UNKNOWN)
        elif name == "LOAD_CONST":
            self.push(const(const_of(self.code, insn)))
        elif name == "RETURN_CONST":
            pass
        elif name == "LOAD_SMALL_INT":
            self.push(const(arg))
        elif name == "LOAD_COMMON_CONSTANT":
            self.push(self.common_constant(arg))
        elif name in {"LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_AND_CLEAR", "LOAD_FAST_BORROW"}:
            self.push(self.locals.get(arg, UNKNOWN))
        elif name in {"LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW"}:
            self.push(self.locals.get(arg >> 4, UNKNOWN))
            self.push(self.locals.get(arg & 15, UNKNOWN))
        elif name in {"STORE_FAST", "STORE_FAST_MAYBE_NULL"}:
            self.store_local(arg, self.pop())
        elif name == "STORE_FAST_LOAD_FAST":
            self.store_local(arg >> 4, self.pop())
            self.push(self.locals.get(arg & 15, UNKNOWN))
        elif name == "STORE_FAST_STORE_FAST":
            self.store_local(arg >> 4, self.pop())
            self.store_local(arg & 15, self.pop())
        elif name == "LOAD_NAME":
            self.push(self.load_name(name_of(self.code, insn)))
        elif name == "STORE_NAME":
            self.store_name(name_of(self.code, insn), self.pop())
        elif name == "LOAD_GLOBAL":
            value = self.m.global_value(name_of(self.code, insn))
            null = v >= (3, 11) and arg & 1
            if null and v < (3, 13):
                self.push(NULL)
            self.push(value)
            if null and v >= (3, 13):
                self.push(NULL)
        elif name == "STORE_GLOBAL":
            self.pop()
        elif name == "PUSH_NULL":
            self.push(NULL)
        elif name == "LOAD_ATTR":
            obj = self.pop()
            self.attrs.add(name_of(self.code, insn))
            value = attribute(obj, name_of(self.code, insn))
            if v >= (3, 12) and arg & 1:
                self.push(value)
                self.push(SelfOf(obj))
            else:
                self.push(value)
        elif name == "LOAD_METHOD":
            obj = self.pop()
            self.attrs.add(name_of(self.code, insn))
            self.push(attribute(obj, name_of(self.code, insn)))
            self.push(SelfOf(obj))
        elif name == "LOAD_SUPER_ATTR":
            self.attrs.add(name_of(self.code, insn))
            self.popn(3)
            self.push(UNKNOWN)
            if arg & 1:
                self.push(UNKNOWN)
        elif name == "STORE_ATTR":
            self.store_attr(insn)
        elif name == "IMPORT_NAME":
            self.import_name(insn)
        elif name == "IMPORT_FROM":
            self.push(attribute(self.peek(1), name_of(self.code, insn)))
        elif name == "IMPORT_STAR":
            self.pop()
        elif name == "LOAD_BUILD_CLASS":
            self.push(BuildClass())
        elif name in {"DUP_TOP", "COPY"}:
            self.push(self.peek(arg if name == "COPY" else 1))
        elif name == "DUP_TOP_TWO":
            a, b = self.peek(2), self.peek(1)
            self.push(a)
            self.push(b)
        elif name in {"ROT_TWO", "ROT_THREE", "ROT_FOUR", "ROT_N", "SWAP"}:
            self.rotate(name, arg)
        elif name in {"BUILD_TUPLE", "BUILD_LIST"}:
            self.push(Seq(tuple(self.popn(arg))))
        elif name in _POP_ARG_PUSH_ONE:
            self.popn(arg)
            self.push(UNKNOWN)
        elif name == "BUILD_MAP":
            self.popn(2 * arg)
            self.push(UNKNOWN)
        elif name == "BUILD_CONST_KEY_MAP":
            self.popn(arg + 1)
            self.push(UNKNOWN)
        elif name in _POP_ONE:
            self.pop()
        elif name == "FORMAT_VALUE":
            self.popn(2 if arg & 4 else 1)
            self.push(UNKNOWN)
        elif name in {"UNPACK_SEQUENCE", "UNPACK_EX"}:
            self.pop()
            count = arg if name == "UNPACK_SEQUENCE" else (arg & 0xFF) + (arg >> 8) + 1
            for _ in range(count):
                self.push(UNKNOWN)
        elif name in {"MAKE_FUNCTION", "MAKE_CLOSURE"}:
            self.make_function(arg)
        elif name == "RETURN_VALUE":
            self.pop()
        elif name == "RAISE_VARARGS":
            self.popn(arg)
        elif name == "KW_NAMES":
            names = const_of(self.code, insn)
            self.kwnames = _str_tuple(names)
        elif name.startswith("CALL"):
            self.call(insn, name)
        elif name.startswith(_FIXED_PREFIXES):
            self.popn(2)
            self.push(UNKNOWN)
        else:  # not modelled: what is below is no longer known
            self.stack = []

    def common_constant(self, index: int) -> Value:
        """3.14+: an operand from CPython's fixed list (`builtins.tuple`, 3.15: None, True ...)."""
        table = COMMON_CONSTANTS.get(self.code.version, ())
        if not 0 <= index < len(table):
            return UNKNOWN
        kind, value = table[index]
        return Ref(str(value), "builtin") if kind == "builtin" else const(value)

    def rotate(self, name: str, arg: int) -> None:
        if name == "SWAP":
            if 0 < arg <= len(self.stack):
                self.stack[-1], self.stack[-arg] = self.stack[-arg], self.stack[-1]
            else:
                self.stack = []
            return
        n = {"ROT_TWO": 2, "ROT_THREE": 3, "ROT_FOUR": 4}.get(name, arg)
        if n > len(self.stack):
            self.stack = []
            return
        top = self.stack.pop()
        self.stack.insert(len(self.stack) - n + 1, top)

    def make_function(self, arg: int) -> None:
        v = self.code.version
        if v < (3, 6):
            self.stack = []  # defaults / annotations counts packed in the argument
            self.push(UNKNOWN)
            return
        if v >= (3, 13):
            popped = self.popn(1)
        else:
            extra = bin(arg & 0xF).count("1")
            popped = self.popn((2 if v < (3, 11) else 1) + extra)
        code = next(
            (p.value for p in popped if isinstance(p, Const) and isinstance(p.value, CodeObject)),
            None,
        )
        if code is None:
            self.push(UNKNOWN)
            return
        qualname = code.qualname
        if not qualname:
            names = [p.value for p in popped if isinstance(p, Const) and isinstance(p.value, str)]
            qualname = names[-1] if names else code.name
        # A definition, not a use: kept off `refs` (reachability counts loads, dossier 0027).
        self.stack.append(Ref(f"{self.m.name}.{qualname}" if self.m.name else qualname, "module"))

    def import_name(self, insn: Instruction) -> None:
        fromlist, level = self.pop(), self.pop()
        name = name_of(self.code, insn)
        depth = level.value if isinstance(level, Const) and isinstance(level.value, int) else 0
        absolute = self.m.absolute(name, depth)
        if absolute is None or not isinstance(fromlist, Const):
            self.push(UNKNOWN)
            return
        if fromlist.value is None and depth == 0:
            self.push(Ref(absolute.split(".")[0], "import"))
        else:
            self.push(Ref(absolute, "import"))

    def store_attr(self, insn: Instruction) -> None:
        obj = self.pop()
        value = self.pop()
        attr = name_of(self.code, insn)
        if isinstance(obj, Result):
            owner, origin, receiver = obj.callee, obj.origin, [obj.site]
        elif isinstance(obj, Ref):
            owner, origin = obj.name, obj.origin
            receiver = [obj.site] if obj.site is not None else []
        else:
            return
        callee = f"{owner}.{attr}="
        if not self.wanted(callee, origin):
            return
        self.facts.append(
            {
                "kind": "store",
                "lang": "python",
                "caller": self.caller,
                "module": self.m.name,
                "callee": callee,
                "address": str(insn.offset),
                "line": self.lines.get(insn.offset),
                "receiver": receiver,
                "args": [values(value)],
                "kwargs": {},
            }
        )

    def wanted(self, callee: str, origin: str) -> bool:
        if self.m.watched is not None:
            return self.m.watched(callee)
        return origin == "import"

    def call(self, insn: Instruction, name: str) -> None:
        v = self.code.version
        arg = insn.arg or 0
        kwnames: tuple[str, ...] = ()
        unpacked = False
        if name == "CALL_FUNCTION_EX":
            extra = 2 if v >= (3, 14) or arg & 1 else 1
            self.popn(extra)
            args: list[Value] = []
            unpacked = True
            pair = v >= (3, 11)
        elif v < (3, 6) and name in {
            "CALL_FUNCTION",
            "CALL_FUNCTION_VAR",
            "CALL_FUNCTION_KW",
            "CALL_FUNCTION_VAR_KW",
        }:
            star = {"CALL_FUNCTION_VAR": 1, "CALL_FUNCTION_KW": 1, "CALL_FUNCTION_VAR_KW": 2}
            if name in star:
                self.popn(star[name])
                unpacked = True
            positional, pairs = arg & 0xFF, (arg >> 8) & 0xFF
            flat = self.popn(2 * pairs)
            keys = [_str_const(flat[2 * k]) for k in range(pairs)]
            args = self.popn(positional)
            legacy = [(k, flat[2 * i + 1]) for i, k in enumerate(keys)]
            self.finish_call(insn, self.pop(), args, legacy, unpacked)
            return
        elif name == "CALL_FUNCTION_KW" or name == "CALL_KW":
            kwnames = _str_tuple(_const_value(self.pop()))
            args = self.popn(arg)
            pair = name == "CALL_KW"
        elif name in {"CALL_FUNCTION", "CALL_METHOD", "CALL"}:
            args = self.popn(arg)
            pair = name != "CALL_FUNCTION"
            if name == "CALL" and v < (3, 13) and self.kwnames is not None:
                kwnames = self.kwnames
        else:  # pragma: no cover - no other base CALL* opcode exists (3.0-3.14)
            self.stack = []
            return
        self.kwnames = None
        if pair:
            first, second = self.popn(2)
            callable_ = _pick_callable(first, second)
            # 3.11+: a decorator is applied as `CALL 0` with the decorated function in the self
            # slot -- the value `_pick_callable` leaves. It escapes into the decorator (0027).
            for slot in (first, second):
                if slot is not callable_ and isinstance(slot, Ref) and slot.origin == "module":
                    self.refs.add(slot.name)
        else:
            callable_ = self.pop()
        split = len(args) - len(kwnames)
        if split < 0:
            self.push(UNKNOWN)
            return
        kwargs_pairs: list[tuple[str | None, Value]] = list(zip(kwnames, args[split:], strict=True))
        self.finish_call(insn, callable_, args[:split], kwargs_pairs, unpacked)

    def finish_call(
        self,
        insn: Instruction,
        callable_: Value,
        args: list[Value],
        kwargs: list[tuple[str | None, Value]],
        unpacked: bool,
    ) -> None:
        if isinstance(callable_, BuildClass):
            name = _const_value(args[1]) if len(args) > 1 else None
            qual = f"{self.m.name}.{name}" if self.m.name else str(name)
            # The class being defined: a definition, not a use (kept off `refs`).
            self.stack.append(Ref(qual, "module") if isinstance(name, str) else UNKNOWN)
            return
        if isinstance(callable_, Ref):
            callee, origin = callable_.name, callable_.origin
            receiver = [callable_.site] if callable_.site is not None else []
        elif isinstance(callable_, Result):
            callee, origin, receiver = f"{callable_.callee}()", callable_.origin, []
        else:
            self.push(UNKNOWN)
            return
        # A function or class passed to a call escapes into it -- a decorator (`@register`), a
        # registry, a callback -- and may be called from there: a reference (dossier 0027;
        # pyreach r03 ran a decorated plugin that "definition is not a use" had dropped).
        for value in (*args, *(v for _, v in kwargs)):
            if isinstance(value, Ref) and value.origin in ("module", "import"):
                self.refs.add(value.name)
        # A name computed at run time: `getattr(o, name)`, `import_module(name)` (dossier 0027).
        position = _DYNAMIC_BY_NAME.get(callee)
        if position is not None and not (
            len(args) > position and isinstance(args[position], Const)
        ):
            self.opaque.add(f"{callee}() with a name computed at run time")
        self.push(Result(callee, insn.index, origin))
        if not self.wanted(callee, origin):
            return
        fact: Fact = {
            "lang": "python",
            "caller": self.caller,
            "module": self.m.name,
            "callee": callee,
            "address": str(insn.offset),
            "line": self.lines.get(insn.offset),
            "receiver": receiver,
            "site": [insn.index],
            "args": [values(a) for a in args],
            "kwargs": {k: values(val) for k, val in kwargs if k is not None},
        }
        if unpacked:
            fact["unpacked"] = True
        self.facts.append(fact)


def _const_value(value: Value) -> object:
    return value.value if isinstance(value, Const) else None


def _str_const(value: Value) -> str | None:
    raw = _const_value(value)
    return raw if isinstance(raw, str) else None


def _str_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, tuple) and all(isinstance(v, str) for v in value):
        return tuple(str(v) for v in value)
    raise PythonFormatError("keyword names are not a tuple of str")


def _pick_callable(first: Value, second: Value) -> Value:
    """Of the two entries a 3.7+ call pops below its arguments: `NULL, callable` (3.11-3.12),
    `callable, NULL` (3.13+) or `method, self` (method loads, every version)."""
    if isinstance(first, Null):
        return second
    if isinstance(second, Null | SelfOf):
        return first
    return UNKNOWN


def _merge(states: list[list[Value] | None]) -> list[Value]:
    if not states or any(s is None for s in states):
        return []
    known = [s for s in states if s is not None]
    depth = len(known[0])
    if any(len(s) != depth for s in known):
        return []
    return [
        column[0] if all(c == column[0] for c in column) else UNKNOWN
        for column in zip(*known, strict=True)
    ]


# --- entry point -------------------------------------------------------------------------------


def _nested(code: CodeObject) -> list[CodeObject]:
    return [c for c in code.consts if isinstance(c, CodeObject)]


def _global_stores(code: CodeObject, out: set[str], seen: set[int]) -> None:
    if id(code) in seen:
        return
    seen.add(id(code))
    for insn in instructions(code):
        table = opcode_table(code.version)
        name = table.names.get(table.base(insn.opcode), insn.name)
        if name in {"STORE_GLOBAL", "DELETE_GLOBAL"}:
            out.add(name_of(code, insn))
    for child in _nested(code):
        _global_stores(child, out, seen)


def _module_bindings(walker: _Walker, rebound: set[str]) -> dict[str, Value]:
    out: dict[str, Value] = {}
    for name, stored in walker.name_values.items():
        if name in rebound:
            continue
        first = stored[0]
        if not isinstance(first, Unknown) and all(s == first for s in stored):
            out[name] = first
    return out


def code_facts(
    code: CodeObject,
    module: str,
    *,
    is_package: bool = False,
    watched: Callable[[str], bool] | None = None,
    graph: dict[str, CodeNode] | None = None,
) -> list[Fact]:
    """Facts for every call in one module's code object and the code nested in it. `module` is
    the dotted module name (`app.crypto`; `""` if unknown), `is_package` whether it is a
    package's `__init__` (for relative imports). `graph`, when given, receives one `CodeNode`
    per code object, keyed by its caller label, for reachability (python/reach.py)."""
    rebound: set[str] = set()
    _global_stores(code, rebound, set())
    top_names = {
        name_of(code, insn)
        for insn in instructions(code)
        if insn.name in {"STORE_NAME", "DELETE_NAME", "STORE_GLOBAL"}
    }
    ctx = _Module(module, is_package, code.version, watched, rebound | top_names, {})
    callers: list[tuple[CodeObject, str]] = []
    parents: dict[int, tuple[CodeObject | None, bool]] = {}  # id -> (parent, parent is a function)
    visited: set[int] = set()

    def visit(current: CodeObject, qual: str, parent_is_function: bool) -> None:
        if id(current) in visited:  # shared through a marshal back-reference
            return
        visited.add(id(current))
        callers.append((current, qual))
        for child in _nested(current):
            if child.qualname:
                child_qual = child.qualname
            elif not qual:
                child_qual = child.name
            elif parent_is_function:
                child_qual = f"{qual}.<locals>.{child.name}"
            else:
                child_qual = f"{qual}.{child.name}"
            parents[id(child)] = (current, parent_is_function)  # `current` is a function
            visit(child, child_qual, bool(child.flags & CO_OPTIMIZED))

    parents[id(code)] = (None, False)
    visit(code, "", False)
    shared = Counter(qual for _, qual in callers)
    seen: Counter[str] = Counter()
    out: list[Fact] = []
    labels: dict[int, str] = {}
    for current, qual in callers:
        label = qual or "<module>"
        seen[qual] += 1
        if shared[qual] > 1:
            label = f"{label}#{seen[qual]}"
        caller = f"{module}:{label}" if module else label
        labels[id(current)] = caller
        walker = _Walker(ctx, current, caller, top=current is code)
        out.extend(walker.run())
        if current is code:
            ctx.bindings = _module_bindings(walker, rebound)
        if graph is not None:
            parent, under_code = parents[id(current)]
            graph[caller] = CodeNode(
                module=module,
                qual=qual,
                parent=labels.get(id(parent), "") if parent is not None else "",
                kind=_kind(current, parent is None, under_code),
                refs=frozenset(walker.refs),
                attrs=frozenset(walker.attrs),
                opaque=frozenset(walker.opaque),
            )
    return out


@dataclass(frozen=True)
class CodeNode:
    """One code object for reachability: who encloses it, whether it runs when that runs, and
    what it references (python/reach.py)."""

    module: str
    qual: str  # "" for the module's own code
    parent: str  # the enclosing code's caller label; "" for the module's own code
    kind: str  # "module", "class" (a class body), "function", "inline" (runs with its parent)
    refs: frozenset[str]
    attrs: frozenset[str]
    opaque: frozenset[str]


def _kind(code: CodeObject, is_module: bool, parent_is_function: bool) -> str:
    """A class body runs when the code defining it runs (Python reference, "Class
    definitions"); a lambda or comprehension runs within the code it is written in, and a
    function nested in a function is counted with it too (a closure is reached when its maker
    is: conservative, since its name is a local the walker does not resolve) -- "inline". A
    function or method defined at module or class level runs only when referenced."""
    if is_module:
        return "module"
    if not code.flags & CO_OPTIMIZED:
        return "class"
    if code.name.startswith("<") or parent_is_function:
        return "inline"
    return "function"
