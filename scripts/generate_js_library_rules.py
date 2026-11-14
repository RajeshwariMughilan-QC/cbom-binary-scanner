"""Generate JavaScript call-site rules for the crypto libraries from their own declarations
(dossier 0034, milestone 5).

Inputs (vendored, pinned): vendor/js-library-types/<date>/<package>-<version>/declarations.d.ts
-- each library's TypeScript declarations (jose and bcryptjs 3 ship theirs; jsonwebtoken,
crypto-js, node-forge, bcrypt and bcryptjs 2 from DefinitelyTyped), at two releases each.
Output: src/cbom_binary_scanner/_internal/params/js_rules_libs.toml

As for Node's own API (generate_js_param_rules.py), positions are never typed here: each call
names its declared parameters, found in every overload of every vendored release, and the
position must agree everywhere or the build stops. An option is a property of an interface the
parameter's declared type names, and must exist. What a parameter means is checked against the
JSDoc of its declaration in the newest release that has it, and the evidence goes in the note.

The declarations come in several shapes, all read the same way into dotted names:
`export declare function sign(...)` (the package's own name is the root), `declare module
"node-forge" { namespace pki { namespace rsa { function generateKeyPair(...) } } }`, `export
declare class SignJWT { setProtectedHeader(...) }`, and a constant typed by an interface whose
methods it has (crypto-js: `const AES: CipherHelper` -> `CryptoJS.AES.encrypt`).

    python scripts/generate_js_library_rules.py           # write
    python scripts/generate_js_library_rules.py --check   # exit 1 if stale
    python scripts/generate_js_library_rules.py --dump jose   # list what was read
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
import tree_sitter_typescript

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_js_param_rules import M, Meanings, _found, m
from generate_jvm_param_rules_libs import render

ROOT = base.ROOT
OUT = base.PARAMS / "js_rules_libs.toml"


# --------------------------------------------------------------------------- the declarations


@dataclass
class Signature:
    params: list[tuple[str, str]]  # (name, type text)
    doc: str


@dataclass
class Declarations:
    functions: dict[str, list[Signature]] = field(default_factory=dict)  # dotted name
    interfaces: dict[str, dict[str, str]] = field(default_factory=dict)  # name -> prop -> doc
    extends: dict[str, list[str]] = field(default_factory=dict)
    typed: dict[str, str] = field(default_factory=dict)  # "CryptoJS.AES" -> "CipherHelper"
    aliases: dict[str, str] = field(default_factory=dict)  # type alias -> its text

    def lookup(self, name: str) -> list[Signature]:
        """A function, or a method of the interface a constant is typed by."""
        if name in self.functions:
            return self.functions[name]
        owner, _, method = name.rpartition(".")
        iface = self.typed.get(owner)
        return self.functions.get(f"{iface}.{method}", []) if iface else []

    def declares(self, name: str) -> bool:
        """A function, a method, or a constant of a declared (callable) interface type
        (crypto-js: `const MD5: HasherHelper`, called as `CryptoJS.MD5(message)`)."""
        return bool(self.lookup(name)) or self.typed.get(name, "") in self.interfaces


def _text(node: tree_sitter.Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _doc(node: tree_sitter.Node) -> str:
    """The `/** ... */` right before a declaration (or its `export` statement)."""
    candidate: tree_sitter.Node | None = node
    for _ in range(3):  # the signature, `declare ...`, `export ...`
        if candidate is None:
            break
        prev, candidate = candidate.prev_named_sibling, candidate.parent
        if prev is not None and prev.type == "comment" and _text(prev).startswith("/**"):
            return re.sub(r"\s+", " ", re.sub(r"^\s*\*", " ", _text(prev), flags=re.M))
        if candidate is None or candidate.type not in ("ambient_declaration", "export_statement"):
            break
    return ""


def read_declarations(source: str, package: str) -> Declarations:
    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_typescript.language_typescript()))
    out = Declarations()
    parts = re.split(r"^==== \S+ ====\n", source, flags=re.M)
    for part in parts[1:] if len(parts) > 1 else parts:
        _walk(parser.parse(part.encode("utf-8")).root_node, package, out)
    return out


def _walk(node: tree_sitter.Node, path: str, out: Declarations) -> None:
    for child in node.named_children:
        t = child.type
        if t == "module":  # declare module "node-forge" { ... }
            body = child.child_by_field_name("body")
            if body is not None:
                _walk(body, _text(child.child_by_field_name("name")).strip("\"'"), out)
        elif t == "internal_module":  # namespace pki { ... } / declare global
            name = _text(child.child_by_field_name("name"))
            body = child.child_by_field_name("body")
            if body is not None:
                _walk(body, f"{path}.{name}" if path and name != "global" else name, out)
        elif t in ("ambient_declaration", "export_statement", "expression_statement"):
            if any(c.type == "global" for c in child.children):  # declare global { ... }
                for body in (c for c in child.named_children if c.type == "statement_block"):
                    _walk(body, "", out)
            else:
                _walk(child, path, out)
        elif t in ("function_signature", "function_declaration"):
            name = _text(child.child_by_field_name("name"))
            key = f"{path}.{name}" if path else name
            out.functions.setdefault(key, []).append(Signature(_params(child), _doc(child)))
        elif t in ("class_declaration", "abstract_class_declaration"):
            cname = _text(child.child_by_field_name("name"))
            body = child.child_by_field_name("body")
            for member in body.named_children if body is not None else []:
                if member.type in ("method_signature", "method_definition"):
                    mname = _text(member.child_by_field_name("name"))
                    key = f"{cname}.{'new' if mname == 'constructor' else mname}"
                    out.functions.setdefault(key, []).append(
                        Signature(_params(member), _doc(member))
                    )
        elif t == "interface_declaration":
            _interface(child, out)
        elif t == "type_alias_declaration":
            name = _text(child.child_by_field_name("name"))
            value = child.child_by_field_name("value")
            out.aliases[name] = _text(value)
            if value is not None and value.type == "object_type":  # type HashOptions = {...}
                props = out.interfaces.setdefault(name, {})
                for member in value.named_children:
                    if member.type == "property_signature":
                        pname = _text(member.child_by_field_name("name"))
                        props[pname] = props.get(pname, "") + " " + _doc(member)
        elif t in ("lexical_declaration", "variable_declaration"):
            for decl in (c for c in child.named_children if c.type == "variable_declarator"):
                name = _text(decl.child_by_field_name("name"))
                ann = _text(decl.child_by_field_name("type")).lstrip(":").strip()
                if path and name and re.fullmatch(r"[\w.]+", ann):
                    out.typed[f"{path}.{name}"] = ann.rsplit(".", 1)[-1]


def _interface(node: tree_sitter.Node, out: Declarations) -> None:
    name = _text(node.child_by_field_name("name"))
    body = node.child_by_field_name("body")
    if not name or body is None:
        return
    props = out.interfaces.setdefault(name, {})
    for clause in (c for c in node.named_children if c.type == "extends_type_clause"):
        out.extends.setdefault(name, []).extend(re.findall(r"\b([A-Z]\w*)", _text(clause)))
    for member in body.named_children:
        pname = _text(member.child_by_field_name("name"))
        if not pname:
            continue
        if member.type == "property_signature":
            props[pname] = props.get(pname, "") + " " + _doc(member)
        elif member.type == "method_signature":
            out.functions.setdefault(f"{name}.{pname}", []).append(
                Signature(_params(member), _doc(member))
            )


def _params(node: tree_sitter.Node) -> list[tuple[str, str]]:
    params = node.child_by_field_name("parameters")
    out = []
    for p in params.named_children if params is not None else []:
        if p.type not in ("required_parameter", "optional_parameter"):
            continue
        name = _text(p.child_by_field_name("pattern"))
        out.append((name, _text(p.child_by_field_name("type")).lstrip().removeprefix(":").strip()))
    return out


def _props(decl: Declarations, type_text: str, seen: set[str] | None = None) -> dict[str, str]:
    """Every property (with its doc) of the interfaces / object types a type names."""
    seen = seen if seen is not None else set()
    out: dict[str, str] = {}
    if type_text.lstrip().startswith("{"):
        out.update(dict.fromkeys(re.findall(r"(\w+)\??\s*:", type_text), ""))
    for name in re.findall(r"\b([A-Za-z]\w*)", type_text):
        if name in seen:
            continue
        seen.add(name)
        if name in decl.interfaces:
            out.update(decl.interfaces[name])
            for parent in decl.extends.get(name, []):
                out.update(_props(decl, parent, seen))
        elif name in decl.aliases:
            out.update(_props(decl, decl.aliases[name], seen))
    return out


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class Call:
    package: str  # the vendored folder's package name ("@types/jsonwebtoken", "jose")
    decl: str  # the declared name ("jsonwebtoken.sign", "SignJWT.setProtectedHeader")
    symbols: tuple[str, ...]  # what the walker calls it in a program
    params: Mapping[str, tuple[M, ...]]
    algorithm: str = ""
    operation: str = ""
    evidence: tuple[str, ...] = ()  # in the function's JSDoc, newest release


def _both(module: str, *names: str) -> tuple[str, ...]:
    """A function as the package exports it, and through a default import's object."""
    return tuple(f"{module}.{n}" for n in names)


_JWT_SIGN_ALG = m("algorithm", "jose_alg", evidence=r"Signature algorithm")
_JOSE_HEADER = {"protectedHeader.alg": m("algorithm", "jose_alg", evidence=r'"alg" \(Algorithm\)')}
_BCRYPT_ROUNDS = m("iterations", "pow2")  # a cost: 2^rounds expansion rounds
_FORGE_MD = ("md5", "sha1", "sha256", "sha384", "sha512")
_ARGON2: Meanings = {
    "options.type": m("algorithm", "js_argon2_type"),
    "options.memoryCost": m("memory_cost", "kib_bytes", "bytes"),
    "options.timeCost": m("iterations", "c_size"),
    "options.parallelism": m("parallelism", "c_size"),
    "options.hashLength": m("output_size", "c_size", "bytes"),
}

CALLS: tuple[Call, ...] = (
    # jsonwebtoken (auth0): the JWS algorithm of a token it signs / accepts.
    Call("@types/jsonwebtoken", "jsonwebtoken.sign", ("jsonwebtoken.sign",),
         {"options.algorithm": _JWT_SIGN_ALG}, operation="sign"),
    Call("@types/jsonwebtoken", "jsonwebtoken.verify", ("jsonwebtoken.verify",),
         {"options.algorithms": m("algorithm", "jose_alg")}, operation="verify"),
    # jose (panva): key generation by JWA name, and the header of what it signs.
    Call("jose", "jose.generateKeyPair", ("jose.generateKeyPair",), {
        "alg": m("algorithm", "jose_alg", evidence=r"JWA Algorithm Identifier"),
        "options.modulusLength": m("key_size", "c_size", "bits", r"RSA modulus length in bits"),
        "options.crv": m("curve", "jose_crv", evidence=r"EC curve or OKP key subtype"),
    }, operation="keygen"),
    Call("jose", "jose.generateSecret", ("jose.generateSecret",),
         {"alg": m("algorithm", "jose_alg", evidence=r"JWA Algorithm Identifier")},
         operation="keygen"),
    Call("jose", "SignJWT.setProtectedHeader", ("jose.SignJWT.setProtectedHeader",),
         _JOSE_HEADER, operation="sign"),
    Call("jose", "CompactSign.setProtectedHeader", ("jose.CompactSign.setProtectedHeader",),
         _JOSE_HEADER, operation="sign"),
    # crypto-js: the algorithm is the helper called; PBKDF2's sizes are in 32-bit words.
    *(Call("@types/crypto-js", f"CryptoJS.{name}.encrypt",
           (f"crypto-js.{name}.encrypt", f"crypto-js/{path}.encrypt"), {},
           algorithm=alg, operation="encrypt")
      for name, path, alg in (("AES", "aes", "AES"), ("TripleDES", "tripledes", "DES-EDE3"),
                              ("DES", "tripledes", "DES"), ("Rabbit", "rabbit", "Rabbit"),
                              ("RC4", "rc4", "RC4"))),
    *(Call("@types/crypto-js", f"CryptoJS.{name}", (f"crypto-js.{name}", f"crypto-js/{path}"),
           {}, algorithm=alg, operation=op)
      for name, path, alg, op in (
          ("MD5", "md5", "MD5", "digest"), ("SHA1", "sha1", "SHA-1", "digest"),
          ("SHA224", "sha224", "SHA-224", "digest"), ("SHA256", "sha256", "SHA-256", "digest"),
          ("SHA384", "sha384", "SHA-384", "digest"), ("SHA512", "sha512", "SHA-512", "digest"),
          ("RIPEMD160", "ripemd160", "RIPEMD-160", "digest"),
          ("HmacMD5", "hmac-md5", "HMAC-MD5", "mac"),
          ("HmacSHA1", "hmac-sha1", "HMAC-SHA-1", "mac"),
          ("HmacSHA256", "hmac-sha256", "HMAC-SHA-256", "mac"),
          ("HmacSHA512", "hmac-sha512", "HMAC-SHA-512", "mac"))),
    Call("@types/crypto-js", "CryptoJS.PBKDF2", ("crypto-js.PBKDF2", "crypto-js/pbkdf2"), {
        "cfg.keySize": m("output_size", "words_bytes", "bytes", r"key size in words"),
        "cfg.iterations": m("iterations", "c_size", evidence=r"number of iterations"),
        "cfg.hasher": m("hash_algorithm", "crypto_js_hasher", evidence=r"hasher to use"),
    }, algorithm="PBKDF2", operation="derive"),
    # node-forge (forge.*): names its algorithms and digests.
    Call("@types/node-forge", "node-forge.pki.rsa.generateKeyPair",
         ("node-forge.pki.rsa.generateKeyPair",),
         {"bits": m("key_size", "c_size", "bits"), "options.bits": m("key_size", "c_size", "bits")},
         algorithm="RSA", operation="keygen"),
    Call("@types/node-forge", "node-forge.pki.ed25519.generateKeyPair",
         ("node-forge.pki.ed25519.generateKeyPair",), {}, algorithm="Ed25519", operation="keygen"),
    Call("@types/node-forge", "node-forge.pkcs5.pbkdf2", ("node-forge.pkcs5.pbkdf2",), {
        "iterations": m("iterations", "c_size"),
        "keySize": m("output_size", "c_size", "bytes"),
        "messageDigest": m("hash_algorithm", "forge_md"),
    }, algorithm="PBKDF2", operation="derive"),
    Call("@types/node-forge", "node-forge.cipher.createCipher", ("node-forge.cipher.createCipher",),
         {"algorithm": m("algorithm", "forge_cipher")}, operation="encrypt"),
    *(Call("@types/node-forge", f"node-forge.md.{md}.create", (f"node-forge.md.{md}.create",), {},
           algorithm=alg, operation="digest")
      for md, alg in zip(_FORGE_MD, ("MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"),
                         strict=True)),
    # bcrypt (native) and bcryptjs: the cost, as a number of rounds or inside a salt.
    *(Call(pkg, f"{mod}.{fn}", (f"{mod}.{fn}",), {param: _BCRYPT_ROUNDS},
           algorithm="bcrypt", operation=op)
      for pkg, mod, salt_param in (("@types/bcrypt", "bcrypt", "saltOrRounds"),
                                   ("bcryptjs", "bcryptjs", "salt"))
      for fn, param, op in (("hash", salt_param, "derive"), ("hashSync", salt_param, "derive"),
                            ("genSalt", "rounds", "keygen"), ("genSaltSync", "rounds", "keygen"))),
    # argon2 (node-argon2): the variant and its costs.
    Call("argon2", "argon2.hash", ("argon2.hash",), _ARGON2, operation="derive"),
)  # fmt: skip


# --------------------------------------------------------------------------- building


def _versions() -> dict[str, dict[str, Declarations]]:
    """package -> version -> declarations."""
    root = base._latest("js-library-types")
    out: dict[str, dict[str, Declarations]] = {}
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        name, _, version = folder.name.rpartition("-")
        package = name.replace("__", "/")
        root_name = package.removeprefix("@types/")
        text = (folder / "declarations.d.ts").read_text(encoding="utf-8")
        out.setdefault(package, {})[version] = read_declarations(text, root_name)
    return out


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version))


def _rule(call: Call, versions: dict[str, Declarations]) -> dict[str, Any]:
    found_in = [v for v, d in versions.items() if d.declares(call.decl)]
    if not found_in:
        raise ValueError(f"{call.package} {call.decl}: declared in no vendored release")
    newest = versions[max(found_in, key=_key)]
    docs = " ".join(s.doc for s in newest.lookup(call.decl))
    for pattern in call.evidence:
        if not _found(pattern, docs):
            raise ValueError(f"{call.decl}: evidence {pattern!r} not in its JSDoc")
    params: list[dict[str, Any]] = []
    notes = set(call.evidence)
    for key, meanings in call.params.items():
        param, _, prop = key.partition(".")
        positions: set[int] = set()
        prop_docs = ""
        for version in found_in:
            decl = versions[version]
            for sig in decl.lookup(call.decl):
                names = [n for n, _ in sig.params]
                if param not in names:
                    continue
                if prop:
                    props = _props(decl, sig.params[names.index(param)][1])
                    if prop.split(".", 1)[0] not in props:
                        continue
                    if decl is newest:
                        prop_docs += " " + props[prop.split(".", 1)[0]]
                positions.add(names.index(param) + 1)
        if not positions:
            raise ValueError(f"{call.decl}: no overload declares {key!r}")
        if not prop and len(positions) != 1:
            raise ValueError(f"{call.decl}: {param!r} at positions {sorted(positions)}")
        for meaning in meanings:
            if meaning.evidence:
                if not _found(meaning.evidence, docs + " " + prop_docs):
                    raise ValueError(f"{call.decl} {key}: {meaning.evidence!r} not found")
                notes.add(meaning.evidence)
            for position in sorted(positions):
                entry: dict[str, Any] = (
                    {"arg": -1, "keyword": f"{position}.{prop}"} if prop else {"arg": position}
                )
                entry |= {"field": meaning.field, "decode": meaning.decode}
                if meaning.unit:
                    entry["unit"] = meaning.unit
                params.append(entry)
    rule: dict[str, Any] = {
        "id": f"js.{call.package.removeprefix('@types/')}.{call.decl}",
        "symbols": list(call.symbols),
        "param": params,
        "note": f"{call.package} {', '.join(sorted(found_in, key=_key))}"
        + (f"; JSDoc: {'; '.join(sorted(notes))}" if notes else ""),
    }
    if call.algorithm:
        rule["algorithm"] = call.algorithm
    if call.operation:
        rule["operation"] = call.operation
    return rule


def build() -> str:
    versions = _versions()
    rules = [_rule(call, versions[call.package]) for call in CALLS]
    text = render(rules)
    return text.replace("generate_jvm_param_rules_libs.py", "generate_js_library_rules.py").replace(
        "from vendor/*-sources (the\n# libraries' own declarations and code; dossier 0033)",
        "from vendor/js-library-types (the\n# libraries' own declarations; dossier 0034)",
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the output is stale")
    parser.add_argument("--dump", metavar="PACKAGE", help="list what was read for a package")
    args = parser.parse_args(argv)
    if args.dump:
        for version, decl in _versions()[args.dump].items():
            print(f"== {version}")
            for name, sigs in sorted(decl.functions.items()):
                print(f"  {name}{[[n for n, _ in s.params] for s in sigs]}")
            for name, iface in sorted(decl.typed.items()):
                print(f"  const {name}: {iface}")
        return 0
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
