"""Generate Ruby call-site rules for ruby-jwt, bcrypt-ruby and rbnacl from their own sources
(dossier 0034, milestone 5).

Inputs (vendored, pinned): vendor/ruby-library-sources/<date>/<library>-<tag>/ -- ruby-jwt
v2.10.3 / v3.3.0, bcrypt-ruby v3.1.20 / v3.1.22 and rbnacl v6.0.1 / v7.1.2 (MIT): the methods
as defined. Output: src/cbom_binary_scanner/_internal/params/ruby_rules_libs.toml

Each call names a method's declared parameters; the method must be defined (as a module
function, `def self.x` or inside `class << self`) in every vendored release with each parameter
at the same position, or the build stops. What a parameter means is checked against the YARD /
comment block above the newest definition. A declared literal default (`algorithm = 'HS256'`)
is implied, by rules limited to the calls that omit it, only when every release declares the
same. A constant alias (rbnacl's `SecretBox = SecretBoxes::XSalsa20Poly1305`) must be assigned
in every release, its comment naming the algorithm.

    python scripts/generate_ruby_library_rules.py           # write
    python scripts/generate_ruby_library_rules.py --check   # exit 1 if stale
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tree_sitter
import tree_sitter_ruby

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_jvm_param_rules_libs import render

from cbom_binary_scanner._internal.params.decode import decode as run_decoder

ROOT = base.ROOT
OUT = base.PARAMS / "ruby_rules_libs.toml"


# --------------------------------------------------------------------------- the sources


@dataclass
class Method:
    params: list[tuple[str, str, str]]  # (name, kind: positional / keyword / rest, default)
    doc: str


@dataclass
class Source:
    methods: dict[str, Method] = field(default_factory=dict)  # "BCrypt::Password.create"
    aliases: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (value, comment)
    text: str = ""


def _text(node: tree_sitter.Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _comment(node: tree_sitter.Node) -> str:
    """The `#` lines right above a definition."""
    lines: list[str] = []
    # A body's first statement: tree-sitter-ruby puts the comments above it before the body.
    parent = node.parent
    if node.prev_named_sibling is None and parent is not None and parent.type == "body_statement":
        node = parent
    prev = node.prev_named_sibling
    while (
        prev is not None
        and prev.type == "comment"
        and prev.end_point[0] >= node.start_point[0] - 1 - len(lines)
    ):
        lines.append(_text(prev).lstrip("#").strip())
        prev = prev.prev_named_sibling
    return " ".join(reversed(lines))


def read_source(directory: Path) -> Source:
    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_ruby.language()))
    out = Source()
    for path in sorted(directory.glob("*.rb")):
        source = path.read_bytes()
        out.text += source.decode("utf-8", "replace")
        _walk(parser.parse(source).root_node, [], False, out)
    return out


def _walk(node: tree_sitter.Node, scope: list[str], singleton: bool, out: Source) -> None:
    module_function = False
    for child in node.named_children:
        t = child.type
        if t in ("module", "class"):
            name = _text(child.child_by_field_name("name"))
            body = child.child_by_field_name("body")
            if body is not None:
                _walk(body, [*scope, name], False, out)
        elif t == "singleton_class":  # class << self
            body = child.child_by_field_name("body")
            if body is not None:
                _walk(body, scope, True, out)
        elif t == "identifier" and _text(child) == "module_function":
            module_function = True
        elif t in ("method", "singleton_method"):
            name = _text(child.child_by_field_name("name"))
            if t == "singleton_method" or singleton or module_function:
                key = f"{'::'.join(scope)}.{name}"
                out.methods[key] = Method(_params(child), _comment(child))
        elif t == "assignment":
            left = child.child_by_field_name("left")
            if left is not None and left.type == "constant":
                full = "::".join([*scope, _text(left)])
                out.aliases[full] = (_text(child.child_by_field_name("right")), _comment(child))


def _params(node: tree_sitter.Node) -> list[tuple[str, str, str]]:
    params = node.child_by_field_name("parameters")
    out = []
    for p in params.named_children if params is not None else []:
        if p.type == "identifier":
            out.append((_text(p), "positional", ""))
        elif p.type == "optional_parameter":
            out.append((_text(p.child_by_field_name("name")), "positional",
                        _text(p.child_by_field_name("value"))))  # fmt: skip
        elif p.type == "keyword_parameter":
            out.append((_text(p.child_by_field_name("name")), "keyword",
                        _text(p.child_by_field_name("value"))))  # fmt: skip
        elif p.type in ("splat_parameter", "hash_splat_parameter", "block_parameter"):
            out.append((_text(p.child_by_field_name("name")), "rest", ""))
    return out


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class M:
    field: str
    decode: str
    unit: str = ""
    evidence: str = ""
    with_arg: int = 0


def m(
    field: str, decode: str, unit: str = "", evidence: str = "", with_arg: int = 0
) -> tuple[M, ...]:
    return (M(field, decode, unit, evidence, with_arg),)


@dataclass(frozen=True)
class Call:
    library: str
    method: str  # as defined: "BCrypt::Password.create"
    symbols: tuple[str, ...]
    params: Mapping[str, tuple[M, ...]]  # a parameter, or "options:cost" for an options-hash key
    algorithm: str = ""
    operation: str = ""
    evidence: tuple[str, ...] = ()
    defaults: tuple[str, ...] = ()


@dataclass(frozen=True)
class Alias:
    """`RbNaCl::SecretBox = SecretBoxes::XSalsa20Poly1305`: a class whose calls name one
    algorithm, by the comment above the assignment or the module's own section comment."""

    library: str
    name: str
    value: str
    evidence: str  # in the release's source text
    symbols: tuple[str, ...]
    algorithm: str
    operation: str


_OPS = r"@param \[Integer\] opslimit the CPU cost"
_MEM = r"@param \[Integer\] memlimit the memory cost, in bytes"
_SIZE = r"@param \[Integer\] digest_size of the output"
_ARGON2 = {
    "opslimit": m("iterations", "sodium_limit:any", evidence=_OPS),
    "memlimit": m("memory_cost", "sodium_limit:any", "bytes", _MEM),
    "digest_size": m("output_size", "c_size", "bytes", _SIZE),
}

CALLS: tuple[Call, ...] = (
    Call("ruby-jwt", "JWT.encode", ("JWT.encode",),
         {"algorithm": m("algorithm", "jose_alg",
                         evidence=r"@param algorithm \[String\] the algorithm used to sign")},
         operation="sign", defaults=("algorithm",)),
    Call("bcrypt-ruby", "BCrypt::Password.create", ("BCrypt::Password.create",),
         {"options:cost": m("iterations", "pow2",
                            evidence=r":cost</tt> option, which is a logarithmic")},
         algorithm="bcrypt", operation="derive"),
    Call("bcrypt-ruby", "BCrypt::Engine.generate_salt", ("BCrypt::Engine.generate_salt",),
         {"cost": m("iterations", "pow2")}, algorithm="bcrypt", operation="keygen"),
    # libsodium's crypto_pwhash_scryptsalsa208sha256 picks N, r and p from the two limits (its
    # pickparams; the scanner's libsodium rule reads them the same way: opslimit, then memlimit).
    Call("rbnacl", "RbNaCl::PasswordHash.scrypt", ("RbNaCl::PasswordHash.scrypt",), {
        "opslimit": (M("iterations", "sodium_scrypt_n:any", evidence=r"opslimit the CPU cost",
                       with_arg=4),
                     M("memory_cost", "sodium_scrypt_memory:any", "bytes", with_arg=4)),
        "memlimit": (),  # read through opslimit's with_arg; listed so its position is checked
        "digest_size": m("output_size", "c_size", "bytes", _SIZE),
    }, algorithm="scrypt", operation="derive"),
    *(Call("rbnacl", f"RbNaCl::PasswordHash.{fn}", (f"RbNaCl::PasswordHash.{fn}",), _ARGON2,
           algorithm=alg, operation="derive")
      for fn, alg in (("argon2i", "Argon2i"), ("argon2id", "Argon2id"))),
)  # fmt: skip

ALIASES: tuple[Alias, ...] = (
    Alias("rbnacl", "RbNaCl::SecretBox", "SecretBoxes::XSalsa20Poly1305",
          r"Secret Key Encryption \(SecretBox\): XSalsa20Poly1305",
          ("RbNaCl::SecretBox.new", "RbNaCl::SecretBoxes::XSalsa20Poly1305.new"),
          "XSalsa20-Poly1305", "encrypt"),
    Alias("rbnacl", "RbNaCl::Box", "Boxes::Curve25519XSalsa20Poly1305",
          r"Public Key Encryption \(Box\): Curve25519XSalsa20Poly1305",
          ("RbNaCl::Box.new", "RbNaCl::Boxes::Curve25519XSalsa20Poly1305.new"),
          "X25519-XSalsa20-Poly1305", "encrypt"),
    Alias("rbnacl", "RbNaCl::SigningKey", "Signatures::Ed25519::SigningKey",
          r"Digital Signatures: Ed25519",
          ("RbNaCl::SigningKey.generate", "RbNaCl::SigningKey.new",
           "RbNaCl::Signatures::Ed25519::SigningKey.generate"),
          "Ed25519", "sign"),
)  # fmt: skip


# --------------------------------------------------------------------------- building


def _versions() -> dict[str, dict[str, Source]]:
    root = base._latest("ruby-library-sources")
    out: dict[str, dict[str, Source]] = {}
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        library, _, tag = folder.name.rpartition("-")
        out.setdefault(library, {})[tag] = read_source(folder)
    return out


def _key(tag: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", tag))


def _found(pattern: str, text: str) -> bool:
    return re.search(pattern.replace(" ", r"\s*"), text) is not None


def _rules(call: Call, versions: dict[str, Source]) -> list[dict[str, Any]]:
    present = sorted((t for t, s in versions.items() if call.method in s.methods), key=_key)
    if len(present) != len(versions):
        raise ValueError(f"{call.method}: defined in {present} of {sorted(versions)}")
    newest = versions[present[-1]].methods[call.method]
    for pattern in call.evidence:
        if not _found(pattern, newest.doc):
            raise ValueError(f"{call.method}: {pattern!r} not in its comment")
    params: list[dict[str, Any]] = []
    notes = set(call.evidence)
    positions_of: dict[str, int] = {}
    for key, meanings in call.params.items():
        name, _, option = key.partition(":")
        positions = set()
        for t in present:
            plist = versions[t].methods[call.method].params
            names = [n for n, _, _ in plist]
            if name not in names:
                raise ValueError(f"{t} {call.method}: no parameter {name!r}")
            kind = plist[names.index(name)][1]
            if kind != "positional":
                raise ValueError(f"{t} {call.method}: {name!r} is {kind}")
            positions.add(names.index(name) + 1)
        if len(positions) != 1:
            raise ValueError(f"{call.method}: {name!r} at {sorted(positions)}")
        positions_of[name] = positions.pop()
        for meaning in meanings:
            if meaning.evidence:
                if not _found(meaning.evidence, newest.doc):
                    raise ValueError(f"{call.method} {key}: {meaning.evidence!r}")
                notes.add(meaning.evidence)
            entry: dict[str, Any] = (
                {"arg": -1, "keyword": option} if option else {"arg": positions_of[name]}
            )  # an options hash's key: Ruby passes it as a keyword argument
            entry |= {"field": meaning.field, "decode": meaning.decode}
            if meaning.unit:
                entry["unit"] = meaning.unit
            if meaning.with_arg:
                entry["with_arg"] = meaning.with_arg
            params.append(entry)
    for meanings in call.params.values():
        for meaning in meanings:
            if meaning.with_arg and meaning.with_arg not in positions_of.values():
                raise ValueError(
                    f"{call.method}: with_arg {meaning.with_arg} is no checked parameter"
                )
    rule: dict[str, Any] = {
        "id": f"ruby.{call.library}.{call.method}", "symbols": list(call.symbols),
        "param": params,
        "note": f"{call.library} {', '.join(present)}"
                + (f"; comment: {'; '.join(sorted(notes))}" if notes else ""),
    }  # fmt: skip
    if call.algorithm:
        rule["algorithm"] = call.algorithm
    if call.operation:
        rule["operation"] = call.operation
    out = [rule]
    for name in call.defaults:
        defaults = {
            next(d for n, _, d in versions[t].methods[call.method].params if n == name)
            for t in present
        }
        if len(defaults) != 1 or not re.fullmatch(r"'[^']*'|\"[^\"]*\"", next(iter(defaults))):
            raise ValueError(f"{call.method}: {name!r} defaults {defaults}")
        text = defaults.pop()
        for meaning in call.params[name]:
            decoded = run_decoder(meaning.decode, [{"str": text[1:-1]}], None)  # type: ignore[arg-type]
            if len(decoded) != 1:
                raise ValueError(f"{call.method}: default {text} does not decode")
            implied: dict[str, Any] = (
                {"algorithm": decoded[0]} if meaning.field == "algorithm"
                else {"implies": {meaning.field: decoded[0]}}
            )  # fmt: skip
            for arity in range(0, positions_of[name]):
                out.append({
                    **{k: v for k, v in rule.items() if k not in ("id", "param", "note")},
                    "id": f"{rule['id']}.default_{name}.{arity}", "arity": arity, **implied,
                    "note": f"the declared default `{name} = {text}` ({call.library} "
                            f"{', '.join(present)})",
                })  # fmt: skip
    return out


def _alias_rule(alias: Alias, versions: dict[str, Source]) -> dict[str, Any]:
    for tag, source in versions.items():
        value = source.aliases.get(alias.name, ("", ""))[0]
        if value != alias.value:
            raise ValueError(f"{alias.library} {tag}: {alias.name} = {value!r}, not {alias.value}")
        if not _found(alias.evidence, source.text):
            raise ValueError(f"{alias.library} {tag}: {alias.evidence!r} not in its source")
    return {
        "id": f"ruby.{alias.library}.{alias.name}", "symbols": list(alias.symbols),
        "algorithm": alias.algorithm, "operation": alias.operation, "param": [],
        "note": f"{alias.library} {', '.join(sorted(versions, key=_key))}: "
                f"{alias.name} = {alias.value}; comment: {alias.evidence}",
    }  # fmt: skip


def build() -> str:
    versions = _versions()
    rules = [r for call in CALLS for r in _rules(call, versions[call.library])]
    rules += [_alias_rule(a, versions[a.library]) for a in ALIASES]
    text = render(rules)
    return text.replace(
        "generate_jvm_param_rules_libs.py", "generate_ruby_library_rules.py"
    ).replace(
        "from vendor/*-sources (the\n# libraries' own declarations and code; dossier 0033)",
        "from vendor/ruby-library-sources (the\n# libraries' own methods; dossier 0034)",
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the output is stale")
    args = parser.parse_args(argv)
    text = build()
    stale = not OUT.is_file() or OUT.read_text(encoding="utf-8") != text
    if args.check:
        if stale:
            print(f"stale: {OUT.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name} ({text.count('[[rule]]')} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
