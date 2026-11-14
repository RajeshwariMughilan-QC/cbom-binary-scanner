"""Call facts from Ruby source (dossier 0034).

The Ruby counterpart of `js_facts.py` (tree-sitter-ruby, MIT), in the same fact shape:

    {"caller": "App.seal", "module": "lib/app.rb", "callee": "OpenSSL::KDF.pbkdf2_hmac",
     "lang": "ruby", "address": "412", "line": 9, "receiver": [], "site": [412],
     "args": [[{"str": "pw"}]], "kwargs": {"iterations": [{"int": 100000}], ...}}

- `callee`: a singleton method on a constant path (`OpenSSL::KDF.pbkdf2_hmac`,
  `OpenSSL::Cipher.new`); a method on an object a call made as `<maker>#<method>`, with the
  maker's site in `receiver` (`c = OpenSSL::Cipher.new(...); c.encrypt` ->
  `OpenSSL::Cipher.new#encrypt`); an attribute setter (`ctx.min_version = :TLS1_2`) as
  `<maker>#min_version=` with the value as its one argument and `"kind": "store"`.
- `args` / `kwargs`: positional values; keyword arguments (`salt: s, iterations: 100_000`) by
  name; a hash literal `{"k" => v}` by `<position>.<key>`. Values: `{"str"}`, `{"int"}`,
  `{"float"}`, `{"bool"}`, `{"none"}`, `{"symbol"}` (`:TLS1_2`), `{"name"}` (a constant path
  that is not the file's own: `OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING`), `{"call"}` (a value a
  call returned; a digest built in place keeps its name: `OpenSSL::Digest.new("SHA256")` ->
  `{"call": "OpenSSL::Digest.new", "first": [{"str": "SHA256"}]}`).
- Known values come from literals, the file's constants (`KEY_BITS = 1024 * 3`, assigned once)
  and locals assigned exactly once in their method (or the file). String / integer `+` and
  integer `* - / ** <<` fold on known operands.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cache

import tree_sitter
import tree_sitter_ruby

from cbom_binary_scanner._internal.scripts.js_facts import _arithmetic
from cbom_binary_scanner._internal.scripts.reach import Graph, short

Value = dict[str, object]
Fact = dict[str, object]

MAX_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_DEPTH = 400
_METHODS = frozenset({"method", "singleton_method", "lambda", "block", "do_block"})


@cache
def _parser() -> tree_sitter.Parser:
    return tree_sitter.Parser(tree_sitter.Language(tree_sitter_ruby.language()))


def _text(node: tree_sitter.Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _string(node: tree_sitter.Node) -> str | None:
    if node.type != "string":
        return None
    out = []
    for child in node.named_children:
        if child.type == "string_content":
            out.append(_text(child))
        elif child.type == "escape_sequence":
            raw = _text(child)
            out.append(
                {"\\n": "\n", "\\t": "\t", "\\\\": "\\", '\\"': '"', "\\'": "'"}.get(raw, raw)
            )
        else:
            return None  # interpolation
    return "".join(out)


def _integer(text: str) -> int | None:
    t = text.replace("_", "").lower()
    try:
        if t.startswith("0x"):
            return int(t, 16)
        if t.startswith("0b"):
            return int(t[2:], 2)
        if t.startswith("0o"):
            return int(t[2:], 8)
        return int(t)
    except ValueError:
        return None


@dataclass
class _Scope:
    parent: _Scope | None
    name: str
    counts: dict[str, int] = field(default_factory=dict)
    values: dict[str, list[Value]] = field(default_factory=dict)

    def lookup(self, var: str) -> list[Value] | None:
        scope: _Scope | None = self
        while scope is not None:
            if var in scope.counts:
                return scope.values.get(var) if scope.counts[var] == 1 else None
            scope = scope.parent
        return None


_VISIBILITY = frozenset({"public", "private", "protected"})
# Calls that run a method named at run time (Ruby core: Object#send, BasicObject#__send__,
# #instance_eval, Module#define_method, #const_get, Kernel#eval).
_DYNAMIC_CALLS = frozenset({
    "send", "public_send", "__send__", "instance_eval", "instance_exec", "class_eval",
    "module_eval", "class_exec", "module_exec", "eval", "define_method", "const_get",
})  # fmt: skip


def _args(call: tree_sitter.Node) -> list[tree_sitter.Node]:
    args = call.child_by_field_name("arguments")
    return list(args.named_children) if args is not None else []


@dataclass
class RubyFile:
    facts: list[Fact]
    error_ratio: float
    graph: Graph  # what reachability needs (scripts/reach.py)


class _Walker:
    def __init__(self, module: str) -> None:
        self.module = module
        self.facts: list[Fact] = []
        self.graph = Graph("<main>")
        self._hidden: set[str] = set()  # `private :name` / `protected :name`
        self.constants: dict[str, list[Value]] = {}
        self.constant_counts: dict[str, int] = {}

    # --- pre-pass ---------------------------------------------------------------------------

    def _count(self, node: tree_sitter.Node, scope: _Scope, depth: int = 0) -> None:
        if depth > _MAX_DEPTH:
            return
        for child in node.named_children:
            if child.type in _METHODS or child.type in ("class", "module", "singleton_class"):
                continue
            if child.type in ("assignment", "operator_assignment"):
                left = child.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    weight = 1 if child.type == "assignment" else 2
                    scope.counts[_text(left)] = scope.counts.get(_text(left), 0) + weight
                elif left is not None and left.type == "left_assignment_list":
                    for ident in (c for c in left.named_children if c.type == "identifier"):
                        scope.counts[_text(ident)] = scope.counts.get(_text(ident), 0) + 2
            self._count(child, scope, depth + 1)

    def _constants(self, root: tree_sitter.Node) -> None:
        stack = [root]
        found: list[tuple[str, tree_sitter.Node]] = []
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type == "assignment":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None and left.type == "constant":
                    found.append((_text(left), right))
        for name, _ in found:
            self.constant_counts[name] = self.constant_counts.get(name, 0) + 1
        for name, value in reversed(found):  # source order: the stack walked it backwards
            self.constants[name] = self._values(value, _Scope(None, ""))

    # --- values -----------------------------------------------------------------------------

    def _values(self, node: tree_sitter.Node, scope: _Scope) -> list[Value]:
        t = node.type
        if t == "parenthesized_statements" and node.named_children:
            return self._values(node.named_children[-1], scope)
        text = _string(node)
        if text is not None:
            return [{"str": text}]
        if t == "integer":
            number = _integer(_text(node))
            return [{"int": number}] if number is not None else []
        if t == "float":
            try:
                return [{"float": float(_text(node).replace("_", ""))}]
            except ValueError:
                return []
        if t in ("true", "false"):
            return [{"bool": t == "true"}]
        if t == "nil":
            return [{"none": True}]
        if t == "simple_symbol":
            return [{"symbol": _text(node).lstrip(":")}]
        if t == "constant":
            name = _text(node)
            if name in self.constants and self.constant_counts.get(name) == 1:
                return list(self.constants[name])
            return [{"name": name}]
        if t == "scope_resolution":
            return [{"name": _text(node).lstrip(":")}]
        if t == "identifier":
            found = scope.lookup(_text(node))
            return list(found) if found is not None else []
        if t == "call":
            callee = self._call_name(node, scope)[0]
            if not callee:
                return []
            value: Value = {"site": node.end_byte, "call": callee}
            args = node.child_by_field_name("arguments")
            first = args.named_children[0] if args is not None and args.named_children else None
            if first is not None and first.type != "pair":
                value["first"] = self._values(first, scope)
            return [value]
        if t == "hash":
            keyed: dict[str, list[Value]] = {}
            for pair in (c for c in node.named_children if c.type == "pair"):
                key = pair.child_by_field_name("key")
                val = pair.child_by_field_name("value")
                if key is None or val is None:
                    continue
                label = (
                    _text(key).rstrip(":")
                    if key.type == "hash_key_symbol"
                    else (
                        _string(key)
                        or (_text(key).lstrip(":") if key.type == "simple_symbol" else None)
                    )
                )
                if label:
                    keyed.setdefault(label, []).extend(self._values(val, scope))
            return [{"obj": keyed}]
        if t == "array":
            return [{"tuple": [self._values(c, scope) for c in node.named_children]}]
        if t == "binary":
            return self._fold(node, scope)
        if t == "unary" and _text(node).startswith("-") and node.named_children:
            operand = self._values(node.named_children[-1], scope)
            ints = [n for v in operand if isinstance(n := v.get("int"), int)]
            return [{"int": -ints[0]}] if len(ints) == 1 and len(operand) == 1 else []
        return []

    def _fold(self, node: tree_sitter.Node, scope: _Scope) -> list[Value]:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        op = node.child_by_field_name("operator")
        if left is None or right is None or op is None:
            return []
        a, b, o = self._values(left, scope), self._values(right, scope), _text(op)
        if len(a) != 1 or len(b) != 1:
            return []
        x, y = a[0], b[0]
        if o == "+" and isinstance(x.get("str"), str) and isinstance(y.get("str"), str):
            return [{"str": str(x["str"]) + str(y["str"])}]  # Ruby does not convert numbers
        i, j = x.get("int"), y.get("int")
        if not isinstance(i, int) or not isinstance(j, int):
            return []
        return [{"int": result}] if (result := _arithmetic(o, i, j)) is not None else []

    # --- calls --------------------------------------------------------------------------------

    def _call_name(self, node: tree_sitter.Node, scope: _Scope) -> tuple[str, list[int]]:
        receiver = node.child_by_field_name("receiver")
        method = node.child_by_field_name("method")
        if method is None:
            return "", []
        name = _text(method)
        if receiver is None:
            return "", []
        if receiver.type in ("constant", "scope_resolution"):
            return f"{_text(receiver).lstrip(':')}.{name}", []
        made = self._made(receiver, scope)
        return (f"{made[0]}#{name}", [made[1]]) if made is not None else ("", [])

    def _made(self, node: tree_sitter.Node, scope: _Scope) -> tuple[str, int] | None:
        if node.type == "parenthesized_statements" and node.named_children:
            node = node.named_children[-1]
        if node.type == "call":
            callee = self._call_name(node, scope)[0]
            return (callee, node.end_byte) if callee else None
        if node.type == "identifier":
            found = scope.lookup(_text(node))
            if found is not None and len(found) == 1 and "site" in found[0]:
                return str(found[0]["call"]), int(found[0]["site"])  # type: ignore[call-overload]
        return None

    # --- the walk -----------------------------------------------------------------------------

    def run(self, root: tree_sitter.Node) -> None:
        self._constants(root)
        scope = _Scope(None, "<main>")
        self._count(root, scope)
        self._walk(root, scope, 0, "")

    def _walk(self, node: tree_sitter.Node, scope: _Scope, depth: int, owner: str) -> None:
        if depth > _MAX_DEPTH:
            return
        visibility = "public"  # a bare `private` / `protected` in a class body applies below it
        for child in node.named_children:
            t = child.type
            if t == "identifier" and _text(child) in _VISIBILITY:
                visibility = _text(child)
            elif t in ("identifier", "constant"):
                self.graph.ref(scope.name, _text(child))
            elif t == "simple_symbol":  # method(:seal), a callback named by symbol
                self.graph.ref(scope.name, _text(child).lstrip(":"))
            elif t == "call":
                method_name = _text(child.child_by_field_name("method"))
                self.graph.ref(scope.name, method_name)
                if method_name in _DYNAMIC_CALLS:
                    self.graph.opaque.add(f"`{method_name}`")
                if method_name in ("private", "protected"):  # private :a, :b / private def a
                    for arg in _args(child):
                        if arg.type == "simple_symbol":
                            self._hidden.add(_text(arg).lstrip(":"))
                        elif arg.type == "method":
                            self._hidden.add(_text(arg.child_by_field_name("name")))
            if t in ("class", "module"):
                name = _text(child.child_by_field_name("name"))
                self._walk(child, scope, depth + 1, f"{owner}::{name}" if owner else name)
                continue
            if t in ("method", "singleton_method"):
                name = _text(child.child_by_field_name("name"))
                label = f"{owner}.{name}" if t == "singleton_method" else f"{owner}#{name}"
                inner = _Scope(None, label.lstrip(".#") if not owner else label)
                self.graph.defined.add(inner.name)
                if name == "method_missing":
                    self.graph.opaque.add("`method_missing`")
                if visibility == "public" or t == "singleton_method":
                    self.graph.roots.add(inner.name)  # callable from any other file
                params = child.child_by_field_name("parameters")
                for ident in self._identifiers(params) if params is not None else []:
                    inner.counts[ident] = 2
                self._count(child, inner)
                self._walk(child, inner, depth + 1, owner)
                continue
            if t == "assignment":
                left = child.child_by_field_name("left")
                right = child.child_by_field_name("right")
                if left is not None and right is not None:
                    if left.type == "identifier":
                        scope.values[_text(left)] = self._values(right, scope)
                    elif left.type == "call":  # a setter: its target is not a call
                        self._store(child, left, right, scope)
                        self._walk(
                            child.child_by_field_name("right") or child, scope, depth + 1, owner
                        )
                        continue
            if t == "call":
                self._fact(child, scope)
            self._walk(child, scope, depth + 1, owner)

    @staticmethod
    def _identifiers(node: tree_sitter.Node) -> list[str]:
        out, stack = [], [node]
        while stack:
            n = stack.pop()
            if n.type == "identifier":
                out.append(_text(n))
            stack.extend(n.named_children)
        return out

    def _store(
        self, node: tree_sitter.Node, left: tree_sitter.Node, right: tree_sitter.Node, scope: _Scope
    ) -> None:
        """`ctx.min_version = :TLS1_2` -> a store fact on the object `ctx` names."""
        receiver = left.child_by_field_name("receiver")
        method = left.child_by_field_name("method")
        if receiver is None or method is None:
            return
        made = self._made(receiver, scope)
        if made is None:
            return
        callee = f"{made[0]}#{_text(method)}="
        self.facts.append({
            "caller": scope.name, "module": self.module, "callee": callee, "lang": "ruby",
            "kind": "store", "address": str(node.end_byte), "line": node.start_point[0] + 1,
            "receiver": [made[1]], "site": [], "args": [self._values(right, scope)],
            "kwargs": {},
        })  # fmt: skip

    def _fact(self, node: tree_sitter.Node, scope: _Scope) -> None:
        callee, receiver = self._call_name(node, scope)
        if not callee:
            return
        args_node = node.child_by_field_name("arguments")
        args: list[list[Value]] = []
        kwargs: dict[str, list[Value]] = {}
        unpacked = False
        for arg in args_node.named_children if args_node is not None else []:
            if arg.type in ("splat_argument", "hash_splat_argument", "block_argument"):
                unpacked = True
                continue
            if arg.type == "pair":  # a keyword argument
                key = arg.child_by_field_name("key")
                value = arg.child_by_field_name("value")
                if key is not None and value is not None:
                    label = _text(key).rstrip(":").lstrip(":")
                    kwargs.setdefault(label, []).extend(map(_data, self._values(value, scope)))
                continue
            values = self._values(arg, scope)
            position = len(args) + 1
            for v in values:
                keyed = v.get("obj")
                for key, found in keyed.items() if isinstance(keyed, dict) else []:
                    kwargs.setdefault(f"{position}.{key}", []).extend(map(_data, found))
            args.append([_data(v) for v in values if "obj" not in v])
        fact: Fact = {
            "caller": scope.name, "module": self.module, "callee": callee, "lang": "ruby",
            "address": str(node.end_byte), "line": node.start_point[0] + 1,
            "receiver": receiver, "site": [node.end_byte], "args": args, "kwargs": kwargs,
        }  # fmt: skip
        if unpacked:
            fact["unpacked"] = True
        self.facts.append(fact)


def _data(value: Value) -> Value:
    """An argument as data (see js_facts._data); a digest built in place keeps its name."""
    if "site" not in value:
        return value
    out: Value = {"call": value["call"]}
    if "first" in value:
        out["first"] = value["first"]
    return out


def _errors(root: tree_sitter.Node) -> int:
    total = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            total += max(node.end_byte - node.start_byte, 1)
            continue
        if node.has_error:
            stack.extend(node.children)
    return total


def ruby_facts(source: bytes, module: str) -> RubyFile:
    if len(source) > MAX_SOURCE_BYTES:
        raise ValueError(f"{len(source)} bytes: over the {MAX_SOURCE_BYTES}-byte limit")
    tree = _parser().parse(source)
    walker = _Walker(module)
    walker.run(tree.root_node)
    walker.graph.roots = {r for r in walker.graph.roots if short(r) not in walker._hidden}
    return RubyFile(walker.facts, _errors(tree.root_node) / max(len(source), 1), walker.graph)
