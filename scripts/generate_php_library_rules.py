"""Generate PHP call-site rules for phpseclib 3 and firebase/php-jwt from their own sources
(dossier 0034, milestone 5).

Inputs (vendored, pinned): vendor/php-library-sources/<date>/ -- phpseclib 3.0.43 / 3.0.58
(MIT) and php-jwt 6.11.1 / 7.0.2 (BSD-3-Clause): the classes as written.
Output: src/cbom_binary_scanner/_internal/params/php_rules_libs.toml

As for PHP's own functions (generate_php_param_rules.py), nothing positional is typed here:
each call names a method's declared parameters, found through the class and its parents
(`AES` -> `Rijndael` -> `BlockCipher` -> `SymmetricKey`) in every vendored release, and the
position must agree everywhere or the build stops. What a parameter means is checked against
the method's docblock in the newest release, and a default (`createKey($bits = 2048)`) is
implied, by a rule limited to the calls that omit it, only when every release declares the same.
Class constants (`RSA::ENCRYPTION_OAEP`) are read from the source with their docblocks.

    python scripts/generate_php_library_rules.py           # write
    python scripts/generate_php_library_rules.py --check   # exit 1 if stale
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
import tree_sitter_php

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_jvm_param_rules_libs import render

from cbom_binary_scanner._internal.params.decode import decode as run_decoder

ROOT = base.ROOT
OUT = base.PARAMS / "php_rules_libs.toml"


# --------------------------------------------------------------------------- the sources


@dataclass
class Method:
    params: list[tuple[str, str]]  # (name, default text or ""); a variadic as "...name"
    doc: str


@dataclass
class Class:
    name: str  # fully qualified: phpseclib3\Crypt\RSA
    parent: str = ""  # fully qualified
    methods: dict[str, Method] = field(default_factory=dict)
    constants: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (value, doc)


def _text(node: tree_sitter.Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _doc(node: tree_sitter.Node) -> str:
    prev = node.prev_named_sibling
    if prev is not None and prev.type == "comment" and _text(prev).startswith("/**"):
        return re.sub(r"\s+", " ", re.sub(r"^\s*\*", " ", _text(prev), flags=re.M))
    return ""


def read_classes(directory: Path) -> dict[str, Class]:
    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_php.language_php()))
    out: dict[str, Class] = {}
    for path in sorted(directory.glob("*.php")):
        root = parser.parse(path.read_bytes()).root_node
        namespace = ""
        uses: dict[str, str] = {}
        for node in root.named_children:
            if node.type == "namespace_definition":
                namespace = _text(node.child_by_field_name("name"))
            elif node.type == "namespace_use_declaration":
                for clause in (c for c in node.named_children if c.type == "namespace_use_clause"):
                    full = _text(next((c for c in clause.named_children if c.type in (
                        "qualified_name", "name")), None)).lstrip("\\")  # fmt: skip
                    alias = clause.child_by_field_name("alias")
                    uses[_text(alias) if alias is not None else full.rsplit("\\", 1)[-1]] = full
            elif node.type == "class_declaration":
                cls = _class(node, namespace, uses)
                out[cls.name] = cls
    return out


def _class(node: tree_sitter.Node, namespace: str, uses: dict[str, str]) -> Class:
    name = f"{namespace}\\{_text(node.child_by_field_name('name'))}"
    parent = ""
    base_clause = next((c for c in node.named_children if c.type == "base_clause"), None)
    if base_clause is not None:
        short = _text(base_clause.named_children[0]).lstrip("\\")
        parent = uses.get(short, short if "\\" in short else f"{namespace}\\{short}")
    cls = Class(name, parent)
    body = node.child_by_field_name("body")
    for member in body.named_children if body is not None else []:
        if member.type == "method_declaration":
            params = []
            for p in member.child_by_field_name("parameters").named_children:  # type: ignore[union-attr]
                var = next((c for c in p.named_children if c.type == "variable_name"), None)
                if var is None:
                    continue
                pname = _text(var).lstrip("$")
                if p.type == "variadic_parameter":
                    pname = f"...{pname}"
                params.append((pname, _text(p.child_by_field_name("default_value"))))
            mname = _text(member.child_by_field_name("name"))
            cls.methods[mname] = Method(params, _doc(member))
        elif member.type == "const_declaration":
            for element in (c for c in member.named_children if c.type == "const_element"):
                kids = element.named_children
                if len(kids) >= 2:
                    cls.constants[_text(kids[0])] = (_text(kids[1]), _doc(member))
    return cls


def _method(classes: dict[str, Class], cls: str, name: str) -> Method | None:
    """A method as `cls` has it: its own, or its nearest parent's."""
    seen: set[str] = set()
    while cls and cls not in seen:
        seen.add(cls)
        found = classes.get(cls)
        if found is None:
            raise ValueError(f"{cls}: not vendored (needed for {name})")
        if name in found.methods:
            return found.methods[name]
        cls = found.parent
    return None


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class M:
    field: str
    decode: str
    unit: str = ""
    evidence: str = ""  # in the method's docblock


def m(field: str, decode: str, unit: str = "", evidence: str = "") -> tuple[M, ...]:
    return (M(field, decode, unit, evidence),)


@dataclass(frozen=True)
class Call:
    library: str  # "phpseclib" / "php-jwt": the vendored folders' prefix
    cls: str  # the class the method is read through
    method: str
    symbols: tuple[str, ...]
    params: Mapping[str, tuple[M, ...]]  # a parameter name, or "#3" for a variadic's place
    algorithm: str = ""
    operation: str = ""
    evidence: tuple[str, ...] = ()
    defaults: tuple[str, ...] = ()  # parameters whose declared default is implied
    when: tuple[tuple[int, str], ...] = ()  # (position, string) the call must pass


_SECLIB = "phpseclib3\\Crypt"
_RSA = f"{_SECLIB}\\RSA"
_RSA_MAKERS = tuple(f"{_RSA}::{f}" for f in ("createKey", "load", "loadPrivateKey",
                                              "loadPublicKey", "loadFormat"))  # fmt: skip
_LOADERS = tuple(f"phpseclib3\\Crypt\\PublicKeyLoader::{f}" for f in (
    "load", "loadPrivateKey", "loadPublicKey"))  # fmt: skip


def _on_rsa(method: str, makers: tuple[str, ...], others: tuple[str, ...]) -> tuple[str, ...]:
    """`<maker>[->getPublicKey][->withX]->method`: the chains a key object is set up through."""
    out = []
    for maker in makers:
        for public in ("", "->getPublicKey"):
            for before in ("", *(f"->{o}" for o in others if o != method)):
                out.append(f"{maker}{public}{before}->{method}")
    return tuple(out)


_WITH = ("withHash", "withMGFHash", "withPadding")
_CIPHERS = (("AES", "AES"), ("Rijndael", "AES"), ("DES", "DES"), ("TripleDES", "DES-EDE3"),
            ("Blowfish", "Blowfish"))  # fmt: skip
_JWT = "Firebase\\JWT"

CALLS: tuple[Call, ...] = (
    # phpseclib: RSA / EC key generation, an RSA key's padding and hashes.
    Call("phpseclib", _RSA, "createKey", (f"{_RSA}::createKey",),
         {"bits": m("key_size", "c_size", "bits")}, algorithm="RSA", operation="keygen",
         defaults=("bits",)),
    Call("phpseclib", f"{_SECLIB}\\EC", "createKey", (f"{_SECLIB}\\EC::createKey",),
         {"curve": m("curve", "node_curve")}, algorithm="EC", operation="keygen"),
    Call("phpseclib", _RSA, "withPadding",
         _on_rsa("withPadding", _RSA_MAKERS + _LOADERS, _WITH),
         {"padding": m("padding", "phpseclib_rsa_padding", evidence=r"@param int \$padding")},
         algorithm="RSA"),
    Call("phpseclib", _RSA, "withHash", _on_rsa("withHash", _RSA_MAKERS, _WITH),
         {"hash": m("hash_algorithm", "node_openssl_name", evidence=r"which hashing function")},
         algorithm="RSA"),
    Call("phpseclib", _RSA, "withMGFHash", _on_rsa("withMGFHash", _RSA_MAKERS, _WITH),
         {"hash": m("hash_algorithm", "node_openssl_name", evidence=r"mask generation function")},
         algorithm="RSA"),
    # phpseclib symmetric ciphers: the mode at construction, the key length, a password's KDF.
    *(Call("phpseclib", f"{_SECLIB}\\{cls}", "__construct", (f"{_SECLIB}\\{cls}::__construct",),
           {"mode": m("mode", "phpseclib_mode", evidence=r"@param string \$mode")},
           algorithm=alg, operation="encrypt")
      for cls, alg in _CIPHERS),
    *(Call("phpseclib", f"{_SECLIB}\\{cls}", "setKeyLength",
           (f"{_SECLIB}\\{cls}::__construct->setKeyLength",),
           {"length": m("key_size", "c_size", "bits", r"key length")}, algorithm=alg)
      for cls, alg in _CIPHERS if cls in ("AES", "Rijndael")),
    *(Call("phpseclib", f"{_SECLIB}\\{cls}", "setPassword",
           (f"{_SECLIB}\\{cls}::__construct->setPassword",), {
               "#3": m("hash_algorithm", "node_openssl_name"),
               "#5": m("iterations", "c_size"),
               "#6": m("output_size", "c_size", "bytes"),
           }, algorithm="PBKDF2", operation="derive",
           evidence=(r"pbkdf1: \$hash, \$salt, \$count, \$dkLen",),
           when=((2, "pbkdf2"),))
      for cls, _ in _CIPHERS),
    Call("phpseclib", f"{_SECLIB}\\Hash", "__construct", (f"{_SECLIB}\\Hash::__construct",),
         {"hash": m("algorithm", "node_openssl_name")}, operation="digest",
         defaults=("hash",)),
    # firebase/php-jwt: the JWS algorithm a token is signed with / a key is used for.
    Call("php-jwt", f"{_JWT}\\JWT", "encode", (f"{_JWT}\\JWT::encode",),
         {"alg": m("algorithm", "jose_alg", evidence=r"Supported algorithms are")},
         operation="sign"),
    Call("php-jwt", f"{_JWT}\\Key", "__construct", (f"{_JWT}\\Key::__construct",),
         {"algorithm": m("algorithm", "jose_alg")}, operation="verify"),
)  # fmt: skip


# --------------------------------------------------------------------------- building


def _versions() -> dict[str, dict[str, dict[str, Class]]]:
    """library -> version -> classes."""
    root = base._latest("php-library-sources")
    out: dict[str, dict[str, dict[str, Class]]] = {}
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        library, _, version = folder.name.rpartition("-")
        out.setdefault(library, {})[version] = read_classes(folder)
    return out


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version))


def _found(pattern: str, text: str) -> bool:
    return re.search(pattern.replace(" ", r"\s*"), text) is not None


def _rules(call: Call, versions: dict[str, dict[str, Class]]) -> list[dict[str, Any]]:
    methods = {v: _method(classes, call.cls, call.method) for v, classes in versions.items()}
    present = sorted((v for v, mt in methods.items() if mt is not None), key=_key)
    if not present:
        raise ValueError(f"{call.cls}::{call.method}: in no vendored release")
    newest = methods[present[-1]]
    assert newest is not None
    for pattern in call.evidence:
        if not _found(pattern, newest.doc):
            raise ValueError(f"{call.cls}::{call.method}: {pattern!r} not in its docblock")
    params: list[dict[str, Any]] = []
    notes = set(call.evidence)
    for key, meanings in call.params.items():
        positions = set()
        for v in present:
            method = methods[v]
            assert method is not None
            names = [n for n, _ in method.params]
            if key.startswith("#"):  # a place in the variadic the docblock lays out
                variadic = next((i for i, n in enumerate(names) if n.startswith("...")), None)
                if variadic is None or int(key[1:]) <= variadic:
                    raise ValueError(f"{call.cls}::{call.method}: {key} is not variadic")
                positions.add(int(key[1:]))
            elif key not in names:
                raise ValueError(f"{v} {call.cls}::{call.method}: no parameter {key!r}")
            else:
                positions.add(names.index(key) + 1)
        if len(positions) != 1:
            raise ValueError(f"{call.cls}::{call.method}: {key!r} at {sorted(positions)}")
        position = positions.pop()
        for meaning in meanings:
            if meaning.evidence:
                if not _found(meaning.evidence, newest.doc):
                    raise ValueError(f"{call.cls}::{call.method} {key}: {meaning.evidence!r}")
                notes.add(meaning.evidence)
            entry: dict[str, Any] = {"arg": position, "field": meaning.field,
                                     "decode": meaning.decode}  # fmt: skip
            if not key.startswith("#"):
                entry = {"arg": position, "keyword": key, **{k: v for k, v in entry.items()
                                                             if k != "arg"}}  # fmt: skip
            if meaning.unit:
                entry["unit"] = meaning.unit
            params.append(entry)
    rule: dict[str, Any] = {
        "id": f"php.{call.library}.{call.cls.rsplit(chr(92), 1)[-1]}.{call.method}",
        "symbols": list(call.symbols), "param": params,
        "note": f"{call.library} {', '.join(present)}"
                + (f"; docblock: {'; '.join(sorted(notes))}" if notes else ""),
    }  # fmt: skip
    if call.when:
        rule["when"] = [{"arg": a, "str": s} for a, s in call.when]
    if call.algorithm:
        rule["algorithm"] = call.algorithm
    if call.operation:
        rule["operation"] = call.operation
    out = [rule]
    for name in call.defaults:
        out.extend(_default_rules(call, name, rule, methods, present))
    return out


def _default_rules(
    call: Call,
    name: str,
    rule: dict[str, Any],
    methods: Mapping[str, Method | None],
    present: list[str],
) -> list[dict[str, Any]]:
    defaults = set()
    position = 0
    for v in present:
        method = methods[v]
        assert method is not None
        names = [n for n, _ in method.params]
        position = names.index(name) + 1
        defaults.add(method.params[position - 1][1])
    if len(defaults) != 1 or "" in defaults:
        raise ValueError(f"{call.cls}::{call.method}: {name!r} defaults {defaults}")
    text = defaults.pop()
    if re.fullmatch(r"(['\"]).*\1", text):
        value: dict[str, object] = {"str": text.strip("\"'")}
    elif re.fullmatch(r"\d+", text):
        value = {"int": int(text)}
    else:
        raise ValueError(f"{call.cls}::{call.method}: default {text!r} is not a literal")
    out = []
    for meaning in call.params[name]:
        decoded = run_decoder(meaning.decode, [value], None)  # type: ignore[arg-type]
        if len(decoded) != 1:
            raise ValueError(f"{call.cls}::{call.method}: default {text!r} does not decode")
        # A default that names the algorithm (`new Hash()` is SHA-256) is the rule's algorithm.
        implied: dict[str, Any] = (
            {"algorithm": decoded[0]} if meaning.field == "algorithm"
            else {"implies": {meaning.field: decoded[0]},
                  **({"implies_units": {meaning.field: meaning.unit}} if meaning.unit else {})}
        )  # fmt: skip
        for arity in range(0, position):  # every call that stops before the parameter
            out.append({
                **{k: v for k, v in rule.items() if k not in ("id", "param", "note")},
                "id": f"{rule['id']}.default_{name}.{arity}", "arity": arity, **implied,
                "note": f"the declared default `{name} = {text}` ({call.library} "
                        f"{', '.join(present)})",
            })  # fmt: skip
    return out


def _padding_table(versions: dict[str, dict[str, Class]]) -> dict[str, str]:
    """phpseclib's RSA padding constants -> the padding each names, by its docblock."""
    meanings = {"OAEP": r"\(OAEP\)", "PKCS1v15": r"PKCS#1",
                "PSS": r"Probabilistic Signature Scheme",
                "none": r"[Dd]o not use any padding"}  # fmt: skip
    expected = {"ENCRYPTION_OAEP": "OAEP", "ENCRYPTION_PKCS1": "PKCS1v15",
                "ENCRYPTION_NONE": "none", "SIGNATURE_PSS": "PSS",
                "SIGNATURE_PKCS1": "PKCS1v15", "SIGNATURE_RELAXED_PKCS1": "PKCS1v15"}  # fmt: skip
    out: dict[str, str] = {}
    for version, classes in versions.items():
        constants = classes[_RSA].constants
        for const, padding in expected.items():
            if const not in constants:
                raise ValueError(f"phpseclib {version}: no RSA::{const}")
            if not _found(meanings[padding], constants[const][1]):
                raise ValueError(f"phpseclib {version}: RSA::{const} doc does not say {padding}")
            out[f"{_RSA}::{const}"] = padding
    return out


def build() -> tuple[str, dict[str, Any]]:
    versions = _versions()
    rules = [r for call in CALLS for r in _rules(call, versions[call.library])]
    text = render(rules)
    text = text.replace(
        "generate_jvm_param_rules_libs.py", "generate_php_library_rules.py"
    ).replace(
        "from vendor/*-sources (the\n# libraries' own declarations and code; dossier 0033)",
        "from vendor/php-library-sources (the\n# libraries' own classes; dossier 0034)",
    )
    return text, {"rsa_padding": _padding_table(versions["phpseclib"])}


def main(argv: list[str]) -> int:
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the output is stale")
    args = parser.parse_args(argv)
    text, tables = build()
    table_path = base.PARAMS / "php_library_tables_generated.json"
    table_text = json.dumps(tables, indent=1, sort_keys=True) + "\n"
    stale = [p for p, t in ((OUT, text), (table_path, table_text))
             if not p.is_file() or p.read_text(encoding="utf-8") != t]  # fmt: skip
    if args.check:
        for p in stale:
            print(f"stale: {p.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    table_path.write_text(table_text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name} ({text.count('[[rule]]')} rules) and {table_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
