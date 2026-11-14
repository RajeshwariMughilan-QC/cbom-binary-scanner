"""Call facts from JavaScript / TypeScript source (dossier 0034).

The script counterpart of `python/facts.py`: a walk over one file's syntax tree
(tree-sitter, MIT), one fact per call whose callee resolves to a dotted name rooted in a
module the file imports or in the WebCrypto global, in the shape the shared rules engine
reads (`params/bytecode_report.py`, language `javascript`):

    {"caller": "makeKey", "module": "app/keys.js", "callee": "crypto.generateKeyPairSync",
     "address": "498", "line": 9, "receiver": [], "site": [498],
     "args": [[{"str": "rsa"}], []], "kwargs": {"2.modulusLength": [{"int": 4096}]}}

- `callee`: through `require("crypto")`, `import crypto from "node:crypto"`,
  `import { createHash as h } from "crypto"`, destructuring (`const { scryptSync } =
  require("crypto")`), `await import("crypto")`, and member chains. The `node:` prefix is
  dropped. `window.` / `self.` / `globalThis.` before the WebCrypto global `crypto` are dropped.
  A method called on an object a call made is `<maker>.<method>` with the maker's site in
  `receiver` (`const c = crypto.createCipheriv(...); c.setAAD(...)` ->
  `crypto.createCipheriv.setAAD`); chained calls the same way.
- `args`: each positional argument's known values: `{"str"}`, `{"int"}`, `{"float"}`,
  `{"bool"}`, `{"none"}`, `{"name"}` (a dotted constant: `crypto.constants.RSA_PKCS1_PADDING`),
  `{"tuple": [...]}` (an array), `{"call"}` (a value a call returned: data, never absorbed into
  the outer call as Python's composed objects are).
  A call's `address` and `site` are its end offset: the calls of one chain
  (`createHash(...).update(...).digest()`) all start at the same byte.
  An object literal's properties (or those of a name bound once to one) go to `kwargs`, keyed
  by the argument's position and nested ones dotted: `subtle.deriveKey(p, k, {name:
  "AES-GCM", length: 256})` -> `3.name`, `3.length`; `{hash: {name: "SHA-256"}}` ->
  `1.hash.name`. Its positional slot is empty. A computed value is an empty list: nothing is
  inferred.
- Names are resolved where a value is known for certain: a binding assigned exactly once in
  its function (or the file), read from that function or a nested one. A name assigned twice
  anywhere in its scope is unknown. Constant folding covers string `+` and integer `+ - * /
  ** <<` on known operands.

`error_ratio` reports how much of the file the grammar could not parse (tree-sitter keeps
parsing around an error); the caller reports it as a coverage gap.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache
from typing import Any

import tree_sitter
import tree_sitter_javascript
import tree_sitter_typescript

from cbom_binary_scanner._internal.scripts.reach import Graph

Value = dict[str, object]
Fact = dict[str, object]

MAX_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_DEPTH = 400  # nesting the walk follows; deeper (generated) code is cut, not crashed on
_GLOBAL_PREFIXES = ("window.", "self.", "globalThis.", "global.")
# A webpack bundle's `__webpack_require__("crypto")`: in a named-ids build an external module's
# id is its request, and the module is `module.exports = require("crypto")`.
_REQUIRE_FORMS = (
    "require", "import", "import.meta.require", "module.require", "__webpack_require__",
)  # fmt: skip
_WEBPACK_REQUIRE = "<webpack_require>"  # a Binding.callee: webpack's require of module ids
# An external module factory: `e => {e.exports = require("crypto")}` (webpack 5).
_WEBPACK_EXTERNAL = re.compile(
    r"(?:\(?\w+\)?\s*=>|function\s*\(\w+\))\s*\{?\s*"
    r"(?:['\"]use strict['\"];?\s*)?\w+\.exports\s*=\s*"
    r"require\(\s*['\"]([^'\"]+)['\"]\s*\)\s*;?\s*\}?"
)
# Interop wrappers that hand back the module they are given (as `x`, or `x` under `.default`):
# esbuild's __toESM, TypeScript's __importDefault / __importStar, Babel's _interopRequire*.
_INTEROP = frozenset({
    "__toESM", "__importDefault", "__importStar", "_interopRequireDefault",
    "_interopRequireWildcard",
})  # fmt: skip
_REQUIRE = "<require>"  # a Binding.callee: the name is a require function
_MODULE_SYNTAX = re.compile(
    rb"^\s*(?:import|export)\b|\brequire\s*\(|\bmodule\.exports\b|\bexports\.", re.M
)
_FUNCTIONS = frozenset({
    "function_declaration", "function_expression", "function", "arrow_function",
    "method_definition", "generator_function_declaration", "generator_function",
})  # fmt: skip


@cache
def _parser(dialect: str) -> tree_sitter.Parser:
    if dialect == "ts":
        language = tree_sitter_typescript.language_typescript()
    elif dialect == "tsx":
        language = tree_sitter_typescript.language_tsx()
    else:
        language = tree_sitter_javascript.language()
    return tree_sitter.Parser(tree_sitter.Language(language))


def dialect_of(name: str) -> str:
    lower = name.lower()
    if lower.endswith((".ts", ".mts", ".cts")) and not lower.endswith(".d.ts"):
        return "ts"
    if lower.endswith(".tsx"):
        return "tsx"
    return "js"


@dataclass
class Binding:
    """What a name stands for at its single assignment."""

    callee: str = ""  # an import / require alias, or a member of one: a dotted name
    values: list[Value] = field(default_factory=list)  # known constant values


@dataclass
class _Scope:
    parent: _Scope | None
    name: str  # the caller label of the function this scope is
    counts: dict[str, int] = field(default_factory=dict)  # assignments per name
    names: dict[str, Binding] = field(default_factory=dict)
    declarators: list[tree_sitter.Node] = field(default_factory=list)  # in source order

    def lookup(self, name: str) -> Binding | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.counts:
                if scope.counts[name] != 1:
                    return None
                return scope.names.get(name)
            scope = scope.parent
        return None


@dataclass
class JsFile:
    facts: list[Fact]
    error_ratio: float  # bytes inside ERROR / MISSING nodes / file bytes
    graph: Graph  # what reachability needs (scripts/reach.py)


def _text(node: tree_sitter.Node) -> str:
    return (node.text or b"").decode("utf-8", "replace")


def _string(node: tree_sitter.Node) -> str | None:
    """A string literal's value (template strings without substitutions too)."""
    if node.type == "template_string" and any(
        c.type == "template_substitution" for c in node.named_children
    ):
        return None
    if node.type not in ("string", "template_string"):
        return None
    out = []
    for child in node.named_children:
        if child.type == "string_fragment":
            out.append(_text(child))
        elif child.type == "escape_sequence":
            raw = _text(child)
            try:
                out.append(raw.encode("latin-1", "backslashreplace").decode("unicode_escape"))
            except (UnicodeDecodeError, UnicodeEncodeError):
                return None
    return "".join(out)


def _number(text: str) -> Value | None:
    t = text.replace("_", "").rstrip("n")
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", t):
            return {"int": int(t, 16)}
        if re.fullmatch(r"0[oO][0-7]+", t):
            return {"int": int(t[2:], 8)}
        if re.fullmatch(r"0[bB][01]+", t):
            return {"int": int(t[2:], 2)}
        if re.fullmatch(r"\d+", t):
            return {"int": int(t)}
        value = float(t)
        return {"int": int(value)} if value.is_integer() and "e" in t.lower() else {"float": value}
    except ValueError:
        return None


def _data(value: Value) -> Value:
    """An argument as data: a call's result passed on (`createCipheriv(alg, scryptSync(...))`)
    is a value, not an object the outer call is built from -- unlike Python's
    `Cipher(algorithms.AES(key), ...)` -- so it keeps its callee and drops its site."""
    return {"call": value["call"]} if "site" in value else value


def _arithmetic(op: str, i: int, j: int) -> int | None:
    """Integer `op` on two known operands; None for anything not exact or out of range."""
    if op == "+":
        return i + j
    if op == "-":
        return i - j
    if op == "*":
        return i * j
    if op in ("**", "<<"):
        return (i**j if op == "**" else i << j) if 0 <= j < 4096 else None
    if op == "/":
        return i // j if j and i % j == 0 else None
    return None


def _arguments(node: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    """A call's arguments, without the comments in between (webpack writes
    `__webpack_require__(/*! crypto */ "crypto")`)."""
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _module_name(text: str) -> str:
    return text.removeprefix("node:")


class _Walker:
    def __init__(self, module: str, source: bytes) -> None:
        self.module = module
        self.source = source
        self.facts: list[Fact] = []
        self.graph = Graph("<module>")
        self._script = False  # no import / export / require: top-level functions are global

    # --- scopes -------------------------------------------------------------------------------

    def _count(self, node: tree_sitter.Node, scope: _Scope, depth: int = 0) -> None:
        """Assignments per name in each function scope (pre-pass)."""
        if depth > _MAX_DEPTH:
            return
        for child in node.named_children:
            if child.type in _FUNCTIONS:
                continue  # its own scope, counted when entered
            if child.type == "variable_declarator":
                scope.declarators.append(child)
                for name in self._pattern_names(child.child_by_field_name("name")):
                    scope.counts[name] = scope.counts.get(name, 0) + 1
            elif child.type in ("assignment_expression", "augmented_assignment_expression"):
                left = child.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    scope.counts[_text(left)] = scope.counts.get(_text(left), 0) + 2
            elif child.type == "update_expression":
                arg = child.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier":
                    scope.counts[_text(arg)] = scope.counts.get(_text(arg), 0) + 2
            elif child.type in ("import_specifier", "namespace_import", "import_clause"):
                for name in self._import_names(child):
                    scope.counts[name] = scope.counts.get(name, 0) + 1
            self._count(child, scope, depth + 1)

    @staticmethod
    def _pattern_names(node: tree_sitter.Node | None) -> list[str]:
        if node is None:
            return []
        if node.type == "identifier":
            return [_text(node)]
        out: list[str] = []
        for child in node.named_children:
            if child.type in ("identifier", "shorthand_property_identifier_pattern"):
                out.append(_text(child))
            elif child.type == "pair_pattern":
                value = child.child_by_field_name("value")
                out.extend(_Walker._pattern_names(value))
            elif child.type in ("object_pattern", "array_pattern", "assignment_pattern"):
                out.extend(_Walker._pattern_names(child))
        return out

    @staticmethod
    def _import_names(node: tree_sitter.Node) -> list[str]:
        if node.type == "import_specifier":
            alias = node.child_by_field_name("alias") or node.child_by_field_name("name")
            return [_text(alias)] if alias is not None else []
        if node.type == "namespace_import":
            return [_text(c) for c in node.named_children if c.type == "identifier"]
        if node.type == "import_clause":
            return [_text(c) for c in node.named_children if c.type == "identifier"]
        return []

    # --- values -------------------------------------------------------------------------------

    def _values(self, node: tree_sitter.Node, scope: _Scope) -> list[Value]:
        t = node.type
        if t in ("parenthesized_expression", "await_expression", "as_expression",
                 "satisfies_expression", "non_null_expression", "type_assertion"):  # fmt: skip
            inner = [c for c in node.named_children if not c.type.endswith("type")]
            return self._values(inner[0], scope) if inner else []
        text = _string(node)
        if text is not None:
            return [{"str": text}]
        if t == "number":
            number = _number(_text(node))
            return [number] if number else []
        if t in ("true", "false"):
            return [{"bool": t == "true"}]
        if t in ("null", "undefined"):
            return [{"none": True}]
        if t == "identifier":
            binding = scope.lookup(_text(node))
            if binding is None:
                return []
            if binding.callee:
                return [{"name": binding.callee}]
            return list(binding.values)
        if t == "member_expression":
            name = self._dotted(node, scope)
            return [{"name": name}] if name else []
        if t in ("call_expression", "new_expression"):
            callee = self._call_name(node, scope)[0]
            return [{"site": node.end_byte, "call": callee}] if callee else []
        if t == "array":
            return [{"tuple": [self._values(c, scope) for c in node.named_children]}]
        if t == "object":  # flattened: {"hash": {"name": "SHA-256"}} -> "hash.name"
            flat: dict[str, list[Value]] = {}
            self._properties(node, scope, "", flat)
            return [{"obj": flat}]
        if t == "binary_expression":
            return self._fold(node, scope)
        if t == "unary_expression" and _text(node).startswith("-"):
            operand = self._values(node.named_children[0], scope) if node.named_children else []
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
        if o == "+" and (isinstance(x.get("str"), str) or isinstance(y.get("str"), str)):
            # JS `+` with a string operand concatenates; an integer is written in decimal
            # (`"aes-" + 256` is "aes-256"). Anything else (a float, a bool) is not folded.
            parts = [
                v.get("str") if isinstance(v.get("str"), str) else v.get("int") for v in (x, y)
            ]
            if all(isinstance(part, str | int) and not isinstance(part, bool) for part in parts):
                return [{"str": "".join(str(part) for part in parts)}]
            return []
        i, j = x.get("int"), y.get("int")
        if not isinstance(i, int) or not isinstance(j, int):
            return []
        return [{"int": result}] if (result := _arithmetic(o, i, j)) is not None else []

    # --- names --------------------------------------------------------------------------------

    def _is_require(self, fn: tree_sitter.Node, scope: _Scope) -> bool:
        """`require`, `import()`, `import.meta.require` / `module.require`, or a name bound
        once to one of them (a bundler's `var __require = import.meta.require`)."""
        if _text(fn) in _REQUIRE_FORMS:
            return True
        if fn.type == "identifier":
            binding = scope.lookup(_text(fn))
            return binding is not None and binding.callee == _REQUIRE
        return False

    def _require_shim(self, value: tree_sitter.Node) -> bool:
        """esbuild's `__require`: a function whose fallback throws `Dynamic require of "x" is not
        supported` (esbuild internal/runtime/runtime.go) -- a require, by esbuild's own words."""
        return value.type in ("call_expression", "arrow_function", "function_expression") and (
            b"Dynamic require of" in (value.text or b"")
        )

    def _require(self, node: tree_sitter.Node, scope: _Scope) -> str:
        """`require("crypto")` / `import("node:crypto")` -> "crypto"; else ""."""
        if node.type != "call_expression":
            return ""
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if fn is None or args is None:
            return ""
        arguments = _arguments(args)
        first = arguments[0] if arguments else None
        if fn.type == "identifier" and first is not None and first.type == "number":
            binding = scope.lookup(_text(fn))
            if binding is not None and binding.callee == _WEBPACK_REQUIRE:
                return self._webpack_ids.get(_text(first), "")  # `a(598)`
        if not self._is_require(fn, scope):
            return ""
        text = _string(first) if first is not None else None
        return _module_name(text) if text else ""

    def _webpack_modules(self, root: tree_sitter.Node) -> None:
        """A production webpack bundle's module table: `{598: e => {e.exports =
        require("node:crypto")}, 188: (e, t, a) => {... a(598) ...}}` (webpack 5's
        `__webpack_modules__`, ids minified to numbers). An external module's id -> its request;
        each factory's third parameter is `__webpack_require__`."""
        stack = [root]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type != "object":
                continue
            pairs = [c for c in node.named_children if c.type == "pair"]
            factories = []
            for pair in pairs:
                key = pair.child_by_field_name("key")
                value = pair.child_by_field_name("value")
                if key is None or value is None or key.type != "number":
                    break
                if value.type not in ("arrow_function", "function_expression", "function"):
                    break
                factories.append(value)
                external = _WEBPACK_EXTERNAL.fullmatch(_text(value))
                if external is not None:
                    self._webpack_ids[_text(key)] = _module_name(external.group(1))
            else:
                if factories and self._webpack_ids:
                    self._factory_nodes.extend(factories)

    def _dotted(self, node: tree_sitter.Node, scope: _Scope) -> str:
        """A member chain rooted in an import alias or the WebCrypto global -> dotted name."""
        t = node.type
        if t in ("parenthesized_expression", "await_expression", "non_null_expression"):
            return self._dotted(node.named_children[0], scope) if node.named_children else ""
        if t == "sequence_expression":  # `(0, import_crypto.createHash)`: its last value
            return self._dotted(node.named_children[-1], scope) if node.named_children else ""
        if t == "identifier":
            binding = scope.lookup(_text(node))
            if binding is not None and binding.callee:
                return "" if binding.callee == _REQUIRE else binding.callee
            if binding is None and _text(node) == "crypto" and "crypto" not in self._declared:
                return "crypto"  # the WebCrypto global (browsers, Node >= 19)
            return ""
        if t == "member_expression":
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            if obj is None or prop is None:
                return ""
            text = _text(node)
            for prefix in _GLOBAL_PREFIXES:
                if text.startswith(prefix + "crypto"):
                    return "crypto" + text[len(prefix) + len("crypto") :].replace("?.", ".")
            base = self._dotted(obj, scope) or self._require(obj, scope)
            if base and _text(prop) == "default" and "." not in base:
                return base  # an interop wrapper's `.default` is the module itself
            return f"{base}.{_text(prop)}" if base else ""
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is not None and _text(fn) in _INTEROP and _arguments(args):
                return self._dotted(_arguments(args)[0], scope)  # __toESM(require("crypto"))
            return self._require(node, scope)
        return ""

    def _call_name(self, node: tree_sitter.Node, scope: _Scope) -> tuple[str, list[int]]:
        """(callee, receiver sites) of a call / `new`."""
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if fn is None:
            return "", []
        name = self._dotted(fn, scope)
        if name:
            return name, []
        if fn.type == "member_expression":  # a method on an object a call made
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            if obj is None or prop is None:
                return "", []
            while obj.type in ("parenthesized_expression", "await_expression"):
                if not obj.named_children:
                    return "", []
                obj = obj.named_children[0]
            made = self._made(obj, scope)
            if made is not None:
                return f"{made[0]}.{_text(prop)}", [made[1]]
        return "", []

    def _made(self, node: tree_sitter.Node, scope: _Scope) -> tuple[str, int] | None:
        """(maker callee, site) of an object a call made: the call itself, or a name bound
        once to one."""
        if node.type in ("call_expression", "new_expression"):
            callee = self._call_name(node, scope)[0]
            return (callee, node.end_byte) if callee else None
        if node.type == "identifier":
            binding = scope.lookup(_text(node))
            if binding is not None:
                sites = [v for v in binding.values if "site" in v]
                if len(sites) == 1 and len(binding.values) == 1:
                    return str(sites[0]["call"]), int(sites[0]["site"])  # type: ignore[call-overload]
        return None

    # --- the walk -----------------------------------------------------------------------------

    def run(self, root: tree_sitter.Node) -> None:
        self._declared: set[str] = set()
        scope = _Scope(None, "<module>")
        self._script = not _MODULE_SYNTAX.search(self.source)
        self._webpack_ids: dict[str, str] = {}
        self._factory_nodes: list[tree_sitter.Node] = []
        self._webpack_modules(root)
        self._count(root, scope)
        self._declared = set(scope.counts)
        self._predeclare(scope)
        self._walk(root, scope, 0)

    def _predeclare(self, scope: _Scope) -> None:
        """Bind every name declared once in this scope before walking it: a function may be
        written before the `var` it reads (bundlers hoist `function`s; a call runs after the
        assignment). The walk binds each again, in order, to the same value."""
        for node in scope.declarators:
            names = self._pattern_names(node.child_by_field_name("name"))
            if names and all(scope.counts.get(n) == 1 for n in names):
                self._declare(node, scope)

    def _walk(self, node: tree_sitter.Node, scope: _Scope, depth: int) -> None:
        if depth > _MAX_DEPTH:
            return
        for child in node.named_children:
            t = child.type
            if t in _FUNCTIONS:
                inner = _Scope(scope, self._function_name(child, scope))
                self.graph.defined.add(inner.name)
                if self._script and scope.name == "<module>" and t == "function_declaration":
                    self.graph.roots.add(inner.name)  # a browser script's global function
                params = child.child_by_field_name("parameters") or child.child_by_field_name(
                    "parameter"
                )
                for name in self._pattern_names(params) if params is not None else []:
                    inner.counts[name] = 2  # a parameter: unknown inside
                if any(child.start_byte == f.start_byte and child.end_byte == f.end_byte
                       for f in self._factory_nodes):  # fmt: skip
                    names = self._pattern_names(params) if params is not None else []
                    if len(names) >= 3:  # (module, exports, __webpack_require__)
                        inner.counts[names[2]] = 1
                        inner.names[names[2]] = Binding(callee=_WEBPACK_REQUIRE)
                body = child.child_by_field_name("body")
                if body is not None:
                    self._count(body, inner)
                    self._predeclare(inner)
                    self._walk(body, inner, depth + 1)
                continue
            if t == "import_statement":
                self._import(child, scope)
                continue
            if t == "variable_declarator":
                self._declare(child, scope)
            if t in ("call_expression", "new_expression"):
                self._fact(child, scope)
                self._opaque(child, scope)
            elif t in ("identifier", "property_identifier", "shorthand_property_identifier"):
                self.graph.ref(scope.name, _text(child))
            self._walk(child, scope, depth + 1)

    def _opaque(self, node: tree_sitter.Node, scope: _Scope) -> None:
        """Calls that run code a static graph cannot name (scripts/reach.py)."""
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        name = _text(fn) if fn is not None else ""
        if name == "eval" or (name == "Function" and node.type == "new_expression"):
            self.graph.opaque.add(f"`{name}`")
        elif fn is not None and self._is_require(fn, scope) and not self._require(node, scope):
            args = node.child_by_field_name("arguments")
            first = _arguments(args)[0] if _arguments(args) else None
            if first is not None and _string(first) is None:
                self.graph.opaque.add("a `require` / `import` of a computed name")

    def _function_name(self, node: tree_sitter.Node, scope: _Scope) -> str:
        name = node.child_by_field_name("name")
        if name is not None:
            label = _text(name)
        else:
            parent = node.parent
            label = ""
            if parent is not None and parent.type == "variable_declarator":
                n = parent.child_by_field_name("name")
                label = _text(n) if n is not None else ""
            elif parent is not None and parent.type == "pair":
                k = parent.child_by_field_name("key")
                label = _text(k) if k is not None else ""
            elif parent is not None and parent.type == "arguments":
                # `var require_store = __commonJS((exports, module) => {...})`: a bundler's
                # module wrapper is named by the variable its call initialises.
                call = parent.parent
                holder = call.parent if call is not None else None
                if holder is not None and holder.type == "variable_declarator":
                    n = holder.child_by_field_name("name")
                    label = _text(n) if n is not None and n.type == "identifier" else ""
            label = label or f"<anonymous@{node.start_point[0] + 1}>"
        return label if scope.name == "<module>" else f"{scope.name}.{label}"

    def _import(self, node: tree_sitter.Node, scope: _Scope) -> None:
        source = node.child_by_field_name("source")
        text = _string(source) if source is not None else None
        if not text:
            return
        module = _module_name(text)
        for clause in (c for c in node.named_children if c.type == "import_clause"):
            for part in clause.named_children:
                if part.type == "identifier":  # default import
                    scope.names[_text(part)] = Binding(callee=module)
                elif part.type == "namespace_import":
                    for ident in (c for c in part.named_children if c.type == "identifier"):
                        scope.names[_text(ident)] = Binding(callee=module)
                elif part.type == "named_imports":
                    for spec in (c for c in part.named_children if c.type == "import_specifier"):
                        name = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or name
                        if name is not None and alias is not None:
                            scope.names[_text(alias)] = Binding(callee=f"{module}.{_text(name)}")

    def _declare(self, node: tree_sitter.Node, scope: _Scope) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None or value is None:
            return
        if name.type == "identifier":
            if self._is_require(value, scope) or self._require_shim(value):
                scope.names[_text(name)] = Binding(callee=_REQUIRE)
                return
            dotted = self._dotted(value, scope)
            if dotted:
                scope.names[_text(name)] = Binding(callee=dotted)
            else:
                scope.names[_text(name)] = Binding(values=self._values(value, scope))
            return
        if name.type == "object_pattern":  # const { createHash, pbkdf2: p } = require("crypto")
            base = self._dotted(value, scope)
            if not base:
                return
            for child in name.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    scope.names[_text(child)] = Binding(callee=f"{base}.{_text(child)}")
                elif child.type == "pair_pattern":
                    key = child.child_by_field_name("key")
                    target = child.child_by_field_name("value")
                    if key is not None and target is not None and target.type == "identifier":
                        scope.names[_text(target)] = Binding(callee=f"{base}.{_text(key)}")

    def _fact(self, node: tree_sitter.Node, scope: _Scope) -> None:
        callee, receiver = self._call_name(node, scope)
        if not callee or self._require(node, scope):
            return
        args_node = node.child_by_field_name("arguments")
        args: list[list[Value]] = []
        kwargs: dict[str, list[Value]] = {}
        unpacked = False
        for arg in _arguments(args_node):
            if arg.type == "spread_element":
                unpacked = True
                args.append([])
            elif arg.type != "comment":
                values = self._values(arg, scope)
                position = len(args) + 1
                for value in values:  # an object literal, or a name bound once to one
                    flat = value.get("obj")
                    for key, found in flat.items() if isinstance(flat, dict) else []:
                        kwargs.setdefault(f"{position}.{key}", []).extend(map(_data, found))
                args.append([_data(v) for v in values if "obj" not in v])
        fact: Fact = {
            "caller": scope.name, "module": self.module, "callee": callee, "lang": "javascript",
            "address": str(node.end_byte), "line": node.start_point[0] + 1,
            "receiver": receiver, "site": [node.end_byte], "args": args, "kwargs": kwargs,
        }  # fmt: skip
        if unpacked:
            fact["unpacked"] = True
        self.facts.append(fact)

    def _properties(
        self, node: tree_sitter.Node, scope: _Scope, prefix: str, out: dict[str, list[Value]]
    ) -> None:
        for prop in node.named_children:
            if prop.type == "pair":
                key = prop.child_by_field_name("key")
                value = prop.child_by_field_name("value")
                if key is None or value is None:
                    continue
                name = _string(key) if key.type == "string" else _text(key)
                if name is None or key.type == "computed_property_name":
                    continue
                path = f"{prefix}{name}"
                if value.type == "object":
                    self._properties(value, scope, f"{path}.", out)
                else:
                    out.setdefault(path, []).extend(self._values(value, scope))
            elif prop.type == "shorthand_property_identifier":
                out.setdefault(f"{prefix}{_text(prop)}", []).extend(self._identifier(prop, scope))

    def _identifier(self, node: tree_sitter.Node, scope: _Scope) -> list[Value]:
        binding = scope.lookup(_text(node))
        if binding is None:
            return []
        return [{"name": binding.callee}] if binding.callee else list(binding.values)


def _errors(root: tree_sitter.Node) -> int:
    """Bytes inside ERROR / MISSING nodes (outermost only)."""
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


def js_facts(source: bytes, module: str) -> JsFile:
    """Facts for one JavaScript / TypeScript file (see the module docstring)."""
    if len(source) > MAX_SOURCE_BYTES:
        raise ValueError(f"{len(source)} bytes: over the {MAX_SOURCE_BYTES}-byte limit")
    tree = _parser(dialect_of(module)).parse(source)
    walker = _Walker(module, source)
    walker.run(tree.root_node)
    ratio = _errors(tree.root_node) / max(len(source), 1)
    return JsFile(walker.facts, ratio, walker.graph)


def iter_calls(facts: list[Fact]) -> Iterator[tuple[str, Any]]:
    for f in facts:
        yield str(f["callee"]), f
