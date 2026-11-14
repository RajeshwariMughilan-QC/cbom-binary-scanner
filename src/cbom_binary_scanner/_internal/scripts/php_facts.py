"""Call facts from PHP source (dossier 0034).

The PHP counterpart of `js_facts.py` (tree-sitter-php, MIT), in the same fact shape:

    {"caller": "App\\\\Vault::seal", "module": "src/Vault.php", "callee": "openssl_encrypt",
     "lang": "php", "address": "812", "line": 14, "receiver": [], "site": [812],
     "args": [[], [{"str": "aes-256-gcm"}], ...], "kwargs": {}}

- `callee`: a function by its name (`\\openssl_encrypt` and an unqualified call inside a
  namespace both name the global function); a static call / `new` by the class's fully
  qualified name through `namespace` and `use` (`RSA::createKey` -> `phpseclib3\\Crypt\\RSA::
  createKey`, `new AES(...)` -> `phpseclib3\\Crypt\\AES::__construct`); a method on an object a
  call made as `<maker>-><method>` with the maker's site in `receiver`.
- `args`: each positional argument's known values: `{"str"}`, `{"int"}`, `{"float"}`,
  `{"bool"}`, `{"none"}`, `{"name"}` (a constant that is not the file's own:
  `OPENSSL_KEYTYPE_RSA`, `RSA::ENCRYPTION_OAEP` qualified), `{"tuple"}` (a list array), `{"call"}`
  (a value a call returned: data). A keyed array's elements go to `kwargs` as
  `<position>.<key>` (`openssl_pkey_new(["private_key_bits" => 2048])` -> `1.private_key_bits`);
  a PHP 8 named argument (`openssl_encrypt(cipher_algo: "...")`) goes to `kwargs` under its name.
- Known values come from literals, the file's own constants (`const X = ...`, `define("X",
  ...)`, each defined once), and variables assigned exactly once in their function (or the
  file's top level). String `.` and integer `+ - * / ** <<` fold on known operands.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache

import tree_sitter
import tree_sitter_php

from cbom_binary_scanner._internal.scripts.js_facts import _arithmetic, _data
from cbom_binary_scanner._internal.scripts.reach import Graph

Value = dict[str, object]
Fact = dict[str, object]

MAX_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_DEPTH = 400
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_STATIC_INCLUDE = re.compile(r"(?:__DIR__|dirname\(__FILE__\))\s*\.\s*(['\"])[^'\"$]*\1")
# Functions that call another named at run time (php.net: "Callbacks / Callables", eval).
_DYNAMIC_CALLS = frozenset({
    "eval", "call_user_func", "call_user_func_array", "forward_static_call",
    "forward_static_call_array", "create_function",
})  # fmt: skip
_FUNCTIONS = frozenset({"function_definition", "method_declaration", "anonymous_function",
                        "arrow_function"})  # fmt: skip
_CALLS = frozenset({"function_call_expression", "scoped_call_expression",
                    "member_call_expression", "nullsafe_member_call_expression",
                    "object_creation_expression"})  # fmt: skip


@cache
def _parser() -> tree_sitter.Parser:
    return tree_sitter.Parser(tree_sitter.Language(tree_sitter_php.language_php()))


def _text(node: tree_sitter.Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _named(node: tree_sitter.Node, kind: str) -> tree_sitter.Node | None:
    return next((c for c in node.named_children if c.type == kind), None)


def _string(node: tree_sitter.Node) -> str | None:
    """A string literal without interpolation (`'...'`, `"..."`, nowdoc / heredoc text)."""
    if node.type not in ("string", "encapsed_string"):
        return None
    out = []
    for child in node.named_children:
        if child.type == "string_content":  # `string_value` in older grammars
            out.append(_text(child))
        elif child.type == "escape_sequence":
            raw = _text(child)
            out.append({"\\n": "\n", "\\t": "\t", "\\\\": "\\", "\\'": "'", '\\"': '"',
                        "\\$": "$"}.get(raw, raw))  # fmt: skip
        else:
            return None  # an interpolated variable / expression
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
        if len(t) > 1 and t.startswith("0") and t.isdigit():
            return int(t, 8)
        return int(t)
    except ValueError:
        return None


@dataclass
class _Scope:
    parent: _Scope | None
    name: str
    counts: dict[str, int] = field(default_factory=dict)  # `$var` assignments
    values: dict[str, list[Value]] = field(default_factory=dict)
    makers: dict[str, tuple[str, int]] = field(default_factory=dict)  # $var -> (maker, site)

    def lookup(self, var: str) -> list[Value] | None:
        if self.counts.get(var) != 1:
            return None
        return self.values.get(var)


@dataclass
class PhpFile:
    facts: list[Fact]
    error_ratio: float
    graph: Graph  # what reachability needs (scripts/reach.py)


class _Walker:
    def __init__(self, module: str) -> None:
        self.module = module
        self.facts: list[Fact] = []
        self.graph = Graph("<main>")
        self.namespace = ""
        self.uses: dict[str, str] = {}  # alias -> fully qualified class
        self.constants: dict[str, list[Value]] = {}
        self.constant_counts: dict[str, int] = {}

    # --- names --------------------------------------------------------------------------------

    def _class(self, node: tree_sitter.Node | None) -> str:
        """A class reference -> its fully qualified name (no leading backslash)."""
        text = _text(node).strip()
        if not text or text in ("self", "static", "parent"):
            return ""
        if text.startswith("\\"):
            return text[1:]
        head, _, rest = text.partition("\\")
        if head in self.uses:
            return self.uses[head] + (f"\\{rest}" if rest else "")
        return f"{self.namespace}\\{text}" if self.namespace else text

    # --- pre-pass: constants and assignment counts ---------------------------------------------

    def _count(self, node: tree_sitter.Node, scope: _Scope, depth: int = 0) -> None:
        if depth > _MAX_DEPTH:
            return
        for child in node.named_children:
            if child.type in _FUNCTIONS:
                continue
            if child.type in ("assignment_expression", "reference_assignment_expression"):
                left = child.child_by_field_name("left")
                if left is not None and left.type == "variable_name":
                    name = _text(left)
                    scope.counts[name] = scope.counts.get(name, 0) + 1
                elif left is not None:  # list($a, $b) = ...: every name is unknown
                    for var in self._variables(left):
                        scope.counts[var] = scope.counts.get(var, 0) + 2
            elif child.type in ("augmented_assignment_expression", "update_expression"):
                for var in self._variables(child)[:1]:
                    scope.counts[var] = scope.counts.get(var, 0) + 2
            elif child.type in (
                "foreach_statement",
                "global_declaration",
                "static_variable_declaration",
            ):
                for var in self._variables(child):
                    scope.counts[var] = scope.counts.get(var, 0) + 2
            self._count(child, scope, depth + 1)

    def _variables(self, node: tree_sitter.Node) -> list[str]:
        out = []
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "variable_name":
                out.append(_text(n))
            stack.extend(n.named_children)
        return out

    # --- values -------------------------------------------------------------------------------

    def _values(self, node: tree_sitter.Node, scope: _Scope) -> list[Value]:
        t = node.type
        if t in ("parenthesized_expression", "argument"):
            label = node.child_by_field_name("name") if t == "argument" else None
            inner = [c for c in node.named_children if label is None or c.id != label.id]
            return self._values(inner[-1], scope) if inner else []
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
        if t == "boolean":
            return [{"bool": _text(node).lower() == "true"}]
        if t == "null":
            return [{"none": True}]
        if t in ("name", "qualified_name"):
            bare = _text(node).lstrip("\\")
            short = bare.rsplit("\\", 1)[-1]
            for key in (bare, short):
                if key in self.constants and self.constant_counts.get(key) == 1:
                    return list(self.constants[key])
            if bare.lower() in ("true", "false"):
                return [{"bool": bare.lower() == "true"}]
            if bare.lower() == "null":
                return [{"none": True}]
            return [{"name": short if "\\" not in bare else bare}]
        if t == "class_constant_access_expression":
            parts = list(node.named_children)
            if len(parts) == 2:
                owner = self._class(parts[0])
                return [{"name": f"{owner}::{_text(parts[1])}"}] if owner else []
            return []
        if t == "variable_name":
            found = scope.lookup(_text(node))
            return list(found) if found is not None else []
        if t in _CALLS:
            callee = self._call_name(node, scope)[0]
            return [{"site": node.end_byte, "call": callee}] if callee else []
        if t == "array_creation_expression":
            return self._array(node, scope)
        if t == "binary_expression":
            return self._fold(node, scope)
        if t == "unary_op_expression" and _text(node).startswith("-"):
            operand = self._values(node.named_children[-1], scope) if node.named_children else []
            ints = [n for v in operand if isinstance(n := v.get("int"), int)]
            return [{"int": -ints[0]}] if len(ints) == 1 and len(operand) == 1 else []
        return []

    def _array(self, node: tree_sitter.Node, scope: _Scope) -> list[Value]:
        keyed: dict[str, list[Value]] = {}
        items: list[list[Value]] = []
        for element in node.named_children:
            if element.type != "array_element_initializer":
                continue
            parts = list(element.named_children)
            if len(parts) == 2:  # key => value
                key_values = self._values(parts[0], scope)
                keys = [v.get("str", v.get("int")) for v in key_values]
                if len(keys) != 1 or keys[0] is None:
                    continue
                if parts[1].type == "array_creation_expression":
                    for nested in self._array(parts[1], scope):
                        for k, v in nested.get("obj", {}).items():  # type: ignore[attr-defined]
                            keyed.setdefault(f"{keys[0]}.{k}", []).extend(v)
                else:
                    keyed.setdefault(str(keys[0]), []).extend(self._values(parts[1], scope))
            elif len(parts) == 1:
                items.append(self._values(parts[0], scope))
        out: list[Value] = []
        if keyed:
            out.append({"obj": keyed})
        if items and not keyed:
            out.append({"tuple": items})
        return out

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
        if o == ".":  # concatenation; an integer is written in decimal
            parts = [
                v.get("str") if isinstance(v.get("str"), str) else v.get("int") for v in (x, y)
            ]
            if all(isinstance(p, str | int) and not isinstance(p, bool) for p in parts):
                return [{"str": "".join(str(p) for p in parts)}]
            return []
        i, j = x.get("int"), y.get("int")
        if not isinstance(i, int) or not isinstance(j, int):
            return []
        return [{"int": result}] if (result := _arithmetic(o, i, j)) is not None else []

    # --- calls --------------------------------------------------------------------------------

    def _call_name(self, node: tree_sitter.Node, scope: _Scope) -> tuple[str, list[int]]:
        t = node.type
        if t == "function_call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type in ("name", "qualified_name"):
                return _text(fn).lstrip("\\").rsplit("\\", 1)[-1], []
            return "", []
        if t == "scoped_call_expression":
            scope_node = node.child_by_field_name("scope")
            name = node.child_by_field_name("name")
            owner = self._class(scope_node)
            return (f"{owner}::{_text(name)}", []) if owner and name is not None else ("", [])
        if t == "object_creation_expression":
            cls = next(
                (c for c in node.named_children if c.type in ("name", "qualified_name")), None
            )
            owner = self._class(cls)
            return (f"{owner}::__construct", []) if owner else ("", [])
        if t in ("member_call_expression", "nullsafe_member_call_expression"):
            obj = node.child_by_field_name("object")
            name = node.child_by_field_name("name")
            if obj is None or name is None:
                return "", []
            made = self._made(obj, scope)
            if made is not None:
                return f"{made[0]}->{_text(name)}", [made[1]]
        return "", []

    def _made(self, node: tree_sitter.Node, scope: _Scope) -> tuple[str, int] | None:
        while node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        if node.type in _CALLS:
            callee = self._call_name(node, scope)[0]
            return (callee, node.end_byte) if callee else None
        if node.type == "variable_name":
            found = scope.lookup(_text(node))
            if found is not None and len(found) == 1 and "site" in found[0]:
                return str(found[0]["call"]), int(found[0]["site"])  # type: ignore[call-overload]
        return None

    # --- the walk -----------------------------------------------------------------------------

    def run(self, root: tree_sitter.Node) -> None:
        self._declarations(root)
        scope = _Scope(None, "<main>")
        self._count(root, scope)
        self._walk(root, scope, 0, "")

    def _declarations(self, root: tree_sitter.Node) -> None:
        """Namespace, `use` imports and the file's constants (first pass)."""
        stack = [root]
        consts: list[tuple[str, tree_sitter.Node]] = []
        while stack:
            node = stack.pop()
            if node.type == "namespace_definition":
                self.namespace = _text(node.child_by_field_name("name")) or self.namespace
            elif node.type == "namespace_use_clause":
                target = _named(node, "qualified_name") or _named(node, "name")
                alias = node.child_by_field_name("alias")
                full = _text(target).lstrip("\\")
                if full:
                    self.uses[_text(alias) or full.rsplit("\\", 1)[-1]] = full
            elif node.type == "const_element":
                parts = node.named_children
                if len(parts) >= 2:
                    consts.append((_text(parts[0]), parts[-1]))
            elif (
                node.type == "function_call_expression"
                and _text(node.child_by_field_name("function")).lstrip("\\") == "define"
            ):
                args = node.child_by_field_name("arguments")
                parts = list(args.named_children) if args is not None else []
                if len(parts) >= 2:
                    label = self._values(parts[0], _Scope(None, ""))
                    if len(label) == 1 and isinstance(label[0].get("str"), str):
                        consts.append((str(label[0]["str"]), parts[1]))
            stack.extend(node.named_children)
        for name, _ in consts:
            self.constant_counts[name] = self.constant_counts.get(name, 0) + 1
        for name, value in consts:  # in order: a constant may use an earlier one
            self.constants[name] = self._values(value, _Scope(None, ""))

    def _walk(self, node: tree_sitter.Node, scope: _Scope, depth: int, cls: str) -> None:
        if depth > _MAX_DEPTH:
            return
        for child in node.named_children:
            t = child.type
            if t in ("class_declaration", "trait_declaration", "interface_declaration",
                     "enum_declaration"):  # fmt: skip
                name = _text(child.child_by_field_name("name"))
                full = f"{self.namespace}\\{name}" if self.namespace else name
                self._walk(child, scope, depth + 1, full)
                continue
            if t in _FUNCTIONS:
                label = (
                    _text(child.child_by_field_name("name"))
                    or f"<closure@{child.start_point[0] + 1}>"
                )
                caller = f"{cls}::{label}" if cls and t == "method_declaration" else label
                inner = _Scope(scope if t == "arrow_function" else None, caller)
                self.graph.defined.add(caller)
                visibility = next(
                    (_text(c) for c in child.named_children if c.type == "visibility_modifier"), ""
                )
                if t == "function_definition" or (
                    t == "method_declaration" and visibility not in ("private", "protected")
                ):
                    self.graph.roots.add(caller)  # callable from any other file
                params = child.child_by_field_name("parameters")
                for var in self._variables(params) if params is not None else []:
                    inner.counts[var] = 2  # a parameter: unknown inside
                body = child.child_by_field_name("body")
                if body is not None:
                    self._count(body, inner)
                    self._walk(body, inner, depth + 1, cls)
                continue
            if t == "assignment_expression":
                left = child.child_by_field_name("left")
                right = child.child_by_field_name("right")
                if left is not None and right is not None and left.type == "variable_name":
                    scope.values[_text(left)] = self._values(right, scope)
            if t in _CALLS:
                self._fact(child, scope)
                self._opaque(child)
            elif t == "name" or (
                t in ("string_content", "string_value") and _IDENT.fullmatch(_text(child))
            ):  # a name, or a callable given as a string ('seal')
                self.graph.ref(scope.name, _text(child))
            elif (
                t == "include_expression"
                or t == "require_expression"
                or t in ("include_once_expression", "require_once_expression")
            ):
                arg = child.named_children[0] if child.named_children else None
                if (
                    arg is not None
                    and arg.type not in ("string", "encapsed_string")
                    and not (_STATIC_INCLUDE.fullmatch(_text(arg)))
                ):  # `__DIR__ . '/vendor/autoload.php'`
                    self.graph.opaque.add("an include of a computed path")
            elif t == "object_creation_expression":
                cls_node = child.named_children[0] if child.named_children else None
                if cls_node is not None and cls_node.type == "variable_name":
                    self.graph.opaque.add("`new $class`")
            self._walk(child, scope, depth + 1, cls)

    def _opaque(self, node: tree_sitter.Node) -> None:
        """Calls that run code a static graph cannot name (scripts/reach.py)."""
        fn = node.child_by_field_name("function") or node.child_by_field_name("name")
        if fn is not None and fn.type in (
            "variable_name",
            "parenthesized_expression",
            "subscript_expression",
            "member_access_expression",
        ):
            self.graph.opaque.add("a call through a variable (`$f()`, `$obj->$m()`)")
        elif fn is not None and _text(fn).lstrip("\\").lower() in _DYNAMIC_CALLS:
            self.graph.opaque.add(f"`{_text(fn).lstrip(chr(92))}`")

    def _fact(self, node: tree_sitter.Node, scope: _Scope) -> None:
        callee, receiver = self._call_name(node, scope)
        if not callee or callee == "define":
            return
        args_node = node.child_by_field_name("arguments") or _named(node, "arguments")
        args: list[list[Value]] = []
        kwargs: dict[str, list[Value]] = {}
        unpacked = False
        for arg in args_node.named_children if args_node is not None else []:
            if arg.type != "argument":
                continue
            if arg.child_count and _text(arg).startswith("..."):
                unpacked = True
                args.append([])
                continue
            name = arg.child_by_field_name("name")
            values = self._values(arg, scope)
            if name is not None:  # a named argument
                kwargs.setdefault(_text(name), []).extend(
                    _data(v) for v in values if "obj" not in v
                )
                continue
            position = len(args) + 1
            for value in values:
                keyed = value.get("obj")
                for key, found in keyed.items() if isinstance(keyed, dict) else []:
                    kwargs.setdefault(f"{position}.{key}", []).extend(map(_data, found))
            args.append([_data(v) for v in values if "obj" not in v])
        fact: Fact = {
            "caller": scope.name, "module": self.module, "callee": callee, "lang": "php",
            "address": str(node.end_byte), "line": node.start_point[0] + 1,
            "receiver": receiver, "site": [node.end_byte], "args": args, "kwargs": kwargs,
        }  # fmt: skip
        if unpacked:
            fact["unpacked"] = True
        self.facts.append(fact)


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


def php_facts(source: bytes, module: str) -> PhpFile:
    if len(source) > MAX_SOURCE_BYTES:
        raise ValueError(f"{len(source)} bytes: over the {MAX_SOURCE_BYTES}-byte limit")
    tree = _parser().parse(source)
    walker = _Walker(module)
    walker.run(tree.root_node)
    return PhpFile(walker.facts, _errors(tree.root_node) / max(len(source), 1), walker.graph)
