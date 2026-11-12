"""Generate JavaScript call-site rules for Node's crypto / tls and WebCrypto from their
declarations (dossier 0034).

Inputs (vendored, pinned): vendor/types-node/<date>/<version>/declarations.d.ts -- DefinitelyTyped's
`@types/node` crypto.d.ts and tls.d.ts (MIT) for each active Node line; vendor/node-api-docs --
Node's own crypto.md / tls.md (MIT) at the matching tags, evidence where the JSDoc is silent.
Output: src/cbom_binary_scanner/_internal/params/js_rules.toml

Positions are never typed here. Each call names its **declared parameters** (`createCipheriv(
algorithm, key, iv, options)`): the generator finds every overload, in every version, and the
position must be the same in all of them or the build stops. An option is a **property of an
interface** the parameter's declared type names (`RSAKeyPairOptions.modulusLength`, through
`extends`, or an inline object type): it must exist, or the build stops. What a parameter means
is checked against the **JSDoc** of its declaration or its function ("Key size in bits", "The
`algorithm` is dependent on OpenSSL") in the newest version that declares it: the API is the same
in every version (the positions prove it), older releases only carry less of Node's documentation
(18.x's `generateKey` never says "bit length"). The evidence is written into the rule's note.

    python scripts/generate_js_param_rules.py           # write
    python scripts/generate_js_param_rules.py --check   # exit 1 if stale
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
from generate_jvm_param_rules_libs import render

ROOT = base.ROOT
OUT = base.PARAMS / "js_rules.toml"


# --------------------------------------------------------------------------- the declarations


@dataclass
class Signature:
    params: list[tuple[str, str]]  # (name, type text)
    doc: str


@dataclass
class Declarations:
    functions: dict[str, list[Signature]] = field(default_factory=dict)  # "crypto.pbkdf2Sync"
    interfaces: dict[str, dict[str, str]] = field(default_factory=dict)  # name -> prop -> doc
    extends: dict[str, list[str]] = field(default_factory=dict)


def _doc(node: tree_sitter.Node) -> str:
    """The `/** ... */` right before a declaration, whitespace-normalised."""
    prev = node.prev_named_sibling
    if prev is None or prev.type != "comment":
        return ""
    text = (prev.text or b"").decode("utf-8", "replace")
    if not text.startswith("/**"):
        return ""
    return re.sub(r"\s+", " ", re.sub(r"^\s*\*", " ", text, flags=re.M))


def read_declarations(source: str) -> Declarations:
    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_typescript.language_typescript()))
    out = Declarations()
    for part in re.split(r"^==== \S+ ====\n", source, flags=re.M)[1:]:
        tree = parser.parse(part.encode("utf-8"))
        _walk(tree.root_node, "", out)
    return out


def _walk(node: tree_sitter.Node, module: str, out: Declarations) -> None:
    for child in node.named_children:
        t = child.type
        if t == "module":  # declare module "crypto" { ... }
            name = child.child_by_field_name("name")
            text = (name.text or b"").decode().strip("\"'") if name is not None else ""
            body = child.child_by_field_name("body")
            if body is not None:
                _walk(body, text.removeprefix("node:"), out)
        elif t in ("ambient_declaration", "expression_statement", "export_statement"):
            _walk(child, module, out)
        elif t == "internal_module":  # namespace webcrypto { ... }
            body = child.child_by_field_name("body")
            if body is not None:
                _walk(body, module, out)
        elif t == "function_signature" and module:
            name = child.child_by_field_name("name")
            if name is not None:
                key = f"{module}.{(name.text or b'').decode()}"
                out.functions.setdefault(key, []).append(Signature(_params(child), _doc(child)))
        elif t == "interface_declaration":
            name = child.child_by_field_name("name")
            body = child.child_by_field_name("body")
            if name is None or body is None:
                continue
            iname = (name.text or b"").decode()
            props = out.interfaces.setdefault(iname, {})
            for clause in (c for c in child.named_children if c.type == "extends_type_clause"):
                out.extends.setdefault(iname, []).extend(
                    re.findall(r"\b([A-Z]\w*)", (clause.text or b"").decode())
                )
            for member in body.named_children:
                pname = member.child_by_field_name("name")
                if pname is None:
                    continue
                text = (pname.text or b"").decode()
                if member.type == "property_signature":
                    props[text] = props.get(text, "") + " " + _doc(member)
                elif member.type == "method_signature" and iname == "SubtleCrypto":
                    out.functions.setdefault(f"SubtleCrypto.{text}", []).append(
                        Signature(_params(member), _doc(member))
                    )


def _params(node: tree_sitter.Node) -> list[tuple[str, str]]:
    params = node.child_by_field_name("parameters")
    out = []
    for p in params.named_children if params is not None else []:
        if p.type not in ("required_parameter", "optional_parameter"):
            continue
        pattern = p.child_by_field_name("pattern")
        ptype = p.child_by_field_name("type")
        name = (pattern.text or b"").decode() if pattern is not None else ""
        text = (ptype.text or b"").decode() if ptype is not None else ""
        out.append((name, text.lstrip().removeprefix(":").strip()))
    return out


def _props(decl: Declarations, type_text: str, seen: set[str] | None = None) -> dict[str, str]:
    """Every property (with its doc) of the interfaces a type names, through `extends`."""
    seen = seen if seen is not None else set()
    out: dict[str, str] = {}
    if type_text.lstrip().startswith("{"):  # an inline object type: `{ length: number }`
        out.update(dict.fromkeys(re.findall(r"(\w+)\??\s*:", type_text), ""))
    for name in re.findall(r"\b([A-Z]\w*)", type_text):
        if name in seen or name not in decl.interfaces:
            continue
        seen.add(name)
        out.update(decl.interfaces[name])
        for parent in decl.extends.get(name, []):
            out.update(_props(decl, parent, seen))
    return out


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class M:
    """What a parameter / option property means: a field, its decoder and unit, and the
    pattern its declaration's (or its function's) JSDoc must contain."""

    field: str
    decode: str
    unit: str = ""
    evidence: str = ""


@dataclass(frozen=True)
class Call:
    decl: str  # "crypto.pbkdf2Sync" / "SubtleCrypto.generateKey"
    params: Mapping[str, tuple[M, ...]]  # a declared parameter (or "param.property") -> meanings
    algorithm: str = ""
    operation: str = ""
    evidence: tuple[str, ...] = ()  # in the function's JSDoc, every version
    # The table is shared by several calls (WebCrypto): a property none of this call's declared
    # types has is left out instead of stopping the build.
    superset: bool = False


Meanings = Mapping[str, tuple[M, ...]]


def m(field: str, decode: str, unit: str = "", evidence: str = "") -> tuple[M, ...]:
    return (M(field, decode, unit, evidence),)


_SSL = "node_openssl_name"
_OPENSSL = r"dependent on (?:the available algorithms supported by the version of )?OpenSSL"
_CIPHER: Meanings = {
    "algorithm": m("algorithm", _SSL, evidence=_OPENSSL),
    "options.authTagLength": m("tag_size", "c_size", "bytes", r"authentication tag in bytes"),
}
_KEYPAIR: Meanings = {
    "type": m("algorithm", "node_key_type"),
    "options.modulusLength": m("key_size", "c_size", "bits", r"[Kk]ey size in bits"),
    "options.namedCurve": m("curve", "node_curve", evidence=r"[Nn]ame of the curve"),
    "options.hashAlgorithm": m("hash_algorithm", _SSL, evidence=r"message digest"),
    "options.saltLength": m("salt_size", "c_size", "bytes", r"salt length in bytes"),
}
_PBKDF2: Meanings = {
    "iterations": m("iterations", "c_size"),
    "keylen": m("output_size", "c_size", "bytes", r"byte length \(`keylen`\)"),
    "digest": m("hash_algorithm", _SSL, evidence=r"digest algorithm specified by `digest`"),
}
_SCRYPT: Meanings = {
    "keylen": m("output_size", "c_size", "bytes"),
    "options.N": m("iterations", "c_size"),
    "options.cost": m("iterations", "c_size"),
    "options.p": m("parallelism", "c_size"),
    "options.parallelization": m("parallelism", "c_size"),
}
_HKDF: Meanings = {
    "digest": m("hash_algorithm", _SSL, evidence=r"@param digest The digest algorithm"),
    "keylen": m("output_size", "c_size", "bytes", r"key of `keylen` bytes"),
}
_SECRET_KEY: Meanings = {
    "type": m("algorithm", "node_key_type"),
    "options.length": m("key_size", "c_size", "bits", r"bit length of the key"),
}
_TLS: Meanings = {
    "options.minVersion": m("tls_versions", "jca_tls_protocol", evidence=r"minimum TLS version"),
    "options.maxVersion": m("tls_versions", "jca_tls_protocol", evidence=r"maximum TLS version"),
    "options.ciphers": m("cipher_suites", "node_cipher_list", evidence=r"[Cc]ipher suite"),
    "options.ecdhCurve": m("tls_groups", "node_groups_list", evidence=r"curve"),
}
# WebCrypto: what an algorithm object's property means depends on the method (`length` is the
# AES key size in generateKey's AesKeyGenParams, the CTR counter width in encrypt's
# AesCtrParams), so each method family reads only its own. Evidence: Node's webcrypto.md.
_WEB_NAME: Meanings = {
    "algorithm": m("algorithm", "webcrypto_name"),
    "algorithm.name": m("algorithm", "webcrypto_name"),
}
_WEB_HASH: Meanings = {
    "algorithm.hash": m("hash_algorithm", "webcrypto_name"),
    "algorithm.hash.name": m("hash_algorithm", "webcrypto_name"),
}
_AES_HMAC_LENGTH = (
    r"length of the AES key to be generated.*number of bits to generate for the HMAC key"
)
_WEB_KEYGEN: Meanings = {
    **_WEB_NAME,
    **_WEB_HASH,
    "algorithm.length": m("key_size", "c_size", "bits", _AES_HMAC_LENGTH),
    "algorithm.modulusLength": m(
        "key_size", "c_size", "bits", r"length in bits of the RSA modulus"
    ),
    "algorithm.namedCurve": m(
        "curve", "node_curve", evidence=r"namedCurve`.{0,200}Must be one of `'P-256'`"
    ),
}
_WEB_SIGN: Meanings = {
    **_WEB_NAME,
    **_WEB_HASH,
    "algorithm.saltLength": m(
        "salt_size", "c_size", "bytes", r"length \(in bytes\) of the random salt"
    ),
}
_WEB_DERIVE: Meanings = {
    **_WEB_NAME,
    **_WEB_HASH,
    "algorithm.iterations": m("iterations", "c_size", evidence=r"number of iterations the PBKDF2"),
}

CALLS: tuple[Call, ...] = (
    Call("crypto.createCipheriv", _CIPHER, operation="encrypt"),
    Call("crypto.createDecipheriv", _CIPHER, operation="decrypt"),
    Call(
        "crypto.createHash",
        {
            "algorithm": m("algorithm", _SSL, evidence=_OPENSSL),
            "options.outputLength": m("output_size", "c_size", "bytes", r"output length in bytes"),
        },
        operation="digest",
    ),
    Call(
        "crypto.createHmac",
        {"algorithm": m("hash_algorithm", _SSL, evidence=_OPENSSL)},
        algorithm="HMAC",
        operation="mac",
    ),
    Call("crypto.pbkdf2", _PBKDF2, algorithm="PBKDF2", operation="derive"),
    Call("crypto.pbkdf2Sync", _PBKDF2, algorithm="PBKDF2", operation="derive"),
    Call("crypto.scrypt", _SCRYPT, algorithm="scrypt", operation="derive"),
    Call("crypto.scryptSync", _SCRYPT, algorithm="scrypt", operation="derive"),
    Call("crypto.hkdf", _HKDF, algorithm="HKDF", operation="derive"),
    Call("crypto.hkdfSync", _HKDF, algorithm="HKDF", operation="derive"),
    Call("crypto.generateKeyPair", _KEYPAIR, operation="keygen"),
    Call("crypto.generateKeyPairSync", _KEYPAIR, operation="keygen"),
    Call("crypto.generateKey", _SECRET_KEY, operation="keygen"),
    Call("crypto.generateKeySync", _SECRET_KEY, operation="keygen"),
    Call(
        "crypto.createSign",
        {"algorithm": m("hash_algorithm", "node_sign_digest", evidence="corresponding digest")},
        operation="sign",
    ),
    Call(
        "crypto.createVerify",
        {"algorithm": m("hash_algorithm", "node_sign_digest")},
        operation="verify",
    ),
    Call(
        "crypto.createECDH",
        {"curveName": m("curve", "node_curve", evidence=r"curve specified by the `curveName`")},
        algorithm="ECDH",
        operation="key-agreement",
    ),
    Call(
        "crypto.publicEncrypt",
        {
            "key.padding": m("padding", "node_rsa_padding"),
            "key.oaepHash": m("hash_algorithm", _SSL),
        },
        algorithm="RSA",
        operation="encrypt",
        evidence=(r"`padding` property",),
    ),
    Call(
        "crypto.privateDecrypt",
        {
            "privateKey.padding": m("padding", "node_rsa_padding"),
            "privateKey.oaepHash": m("hash_algorithm", _SSL),
        },
        algorithm="RSA",
        operation="decrypt",
    ),
    Call("tls.createSecureContext", _TLS, algorithm="TLS"),
    Call("tls.connect", _TLS, algorithm="TLS"),
    Call("tls.createServer", _TLS, algorithm="TLS"),
    *(Call(f"SubtleCrypto.{name}", table, operation=op, superset=True) for name, table, op in (
        ("generateKey", _WEB_KEYGEN, "keygen"), ("encrypt", _WEB_NAME, "encrypt"),
        ("decrypt", _WEB_NAME, "decrypt"), ("sign", _WEB_SIGN, "sign"),
        ("verify", _WEB_SIGN, "verify"), ("deriveBits", _WEB_DERIVE, "derive"),
        ("deriveKey", _WEB_DERIVE, "derive"), ("digest", _WEB_NAME, "digest"),
    )),
)  # fmt: skip

_SUBTLE_SYMBOLS = ("crypto.subtle", "crypto.webcrypto.subtle")


# --------------------------------------------------------------------------- building


def _rule(call: Call, versions: dict[str, Declarations], node_docs: str) -> dict[str, Any] | None:
    params: list[dict[str, Any]] = []
    notes: set[str] = set()
    found_in = [v for v, d in versions.items() if call.decl in d.functions]
    if not found_in:
        raise ValueError(f"{call.decl}: declared in no vendored version")
    newest = max(found_in, key=lambda v: tuple(int(x) for x in v.split(".")))
    for version in [newest]:
        decl = versions[version]
        docs = " ".join(s.doc for s in decl.functions[call.decl]) + " " + node_docs
        for pattern in call.evidence:
            if not _found(pattern, docs):
                raise ValueError(f"{version} {call.decl}: evidence {pattern!r} not in its JSDoc")
    for key, meanings in call.params.items():
        param, _, prop = key.partition(".")
        positions: set[int] = set()
        for version in found_in:
            decl = versions[version]
            for sig in decl.functions[call.decl]:
                names = [n for n, _ in sig.params]
                if param not in names:
                    continue
                positions.add(names.index(param) + 1)
                if prop:
                    props = _props(decl, sig.params[names.index(param)][1])
                    top = prop.split(".", 1)[0]
                    if top not in props and not call.decl.startswith("SubtleCrypto"):
                        continue
        if not positions:
            raise ValueError(f"{call.decl}: no overload declares {param!r}")
        if not prop and len(positions) != 1:
            raise ValueError(f"{call.decl}: {param!r} at positions {sorted(positions)}")
        if prop and not _declared_somewhere(call, param, prop, versions, found_in):
            if call.superset:
                continue
            raise ValueError(f"{call.decl}: no interface of {param!r} has {prop!r}")
        if prop:  # an options object at several positions (tls.connect(options) / (port, options))
            _no_other_object(call, param, prop, positions, versions, found_in)
        for m in meanings:
            if m.evidence:
                for version in [newest]:
                    decl = versions[version]
                    text = (
                        node_docs
                        + " "
                        + " ".join(s.doc for s in decl.functions[call.decl])
                        + " "
                        + " ".join(
                            _props(decl, t).get(prop.split(".", 1)[0], "")
                            for s in decl.functions[call.decl]
                            for n, t in s.params
                            if n == param
                        )
                    )
                    if not _found(m.evidence, text):
                        raise ValueError(f"{version} {call.decl} {key}: {m.evidence!r} not found")
                notes.add(m.evidence)
            for position in sorted(positions):
                entry: dict[str, Any] = {"field": m.field, "decode": m.decode}
                if prop:
                    entry = {"arg": -1, "keyword": f"{position}.{prop}", **entry}
                else:
                    entry = {"arg": position, **entry}
                if m.unit:
                    entry["unit"] = m.unit
                params.append(entry)
    if call.decl.startswith("SubtleCrypto."):
        method = call.decl.split(".", 1)[1]
        symbols = [f"{s}.{method}" for s in _SUBTLE_SYMBOLS]
    else:
        symbols = [call.decl]
    evidence = notes | set(call.evidence)
    rule: dict[str, Any] = {
        "id": f"node.{call.decl}", "symbols": symbols, "param": params,
        "note": f"@types/node {', '.join(sorted(found_in))}"
                + (f"; JSDoc: {'; '.join(sorted(evidence))}" if evidence else ""),
    }  # fmt: skip
    if call.algorithm:
        rule["algorithm"] = call.algorithm
    if call.operation:
        rule["operation"] = call.operation
    return rule


def _no_other_object(
    call: Call,
    param: str,
    prop: str,
    positions: set[int],
    versions: dict[str, Declarations],
    found_in: list[str],
) -> None:
    """At each position the options object takes, no other overload may declare a different
    parameter whose type has the same property: an object there would be ambiguous."""
    top = prop.split(".", 1)[0]
    for version in found_in:
        decl = versions[version]
        for sig in decl.functions[call.decl]:
            for index, (name, type_text) in enumerate(sig.params, start=1):
                if index in positions and name != param and top in _props(decl, type_text):
                    raise ValueError(f"{call.decl}: {name!r} at {index} also has {top!r}")


def _found(pattern: str, text: str) -> bool:
    """`pattern` in a JSDoc, a space in it matching any whitespace or none: the declarations'
    line wrapping differs between releases ("key of`keylen` bytes")."""
    return re.search(pattern.replace(" ", r"\s*"), text) is not None


def _declared_somewhere(
    call: Call, param: str, prop: str, versions: dict[str, Declarations], found_in: list[str]
) -> bool:
    """`prop`'s first segment is a property of an interface the parameter's type names (in
    some version); WebCrypto's `algorithm` also takes a bare name (`"SHA-256"`)."""
    top = prop.split(".", 1)[0]
    for version in found_in:
        decl = versions[version]
        for sig in decl.functions[call.decl]:
            for name, type_text in sig.params:
                if name == param and top in _props(decl, type_text):
                    return True
    return False


_NODE_DOC_FILES = ("crypto.md", "tls.md", "webcrypto.md")


def build() -> str:
    root = base._latest("types-node")
    versions = {d.name: read_declarations((d / "declarations.d.ts").read_text(encoding="utf-8"))
                for d in sorted(root.iterdir()) if (d / "declarations.d.ts").is_file()}  # fmt: skip
    docs_root = base._latest("node-api-docs")
    newest_docs = max(
        (d for d in docs_root.iterdir() if d.is_dir()),
        key=lambda d: tuple(int(x) for x in d.name.lstrip("v").split(".")),
    )
    node_docs = re.sub(r"\s+", " ", " ".join(
        (newest_docs / n).read_text(encoding="utf-8") for n in _NODE_DOC_FILES
    ))  # fmt: skip
    rules = [r for call in CALLS if (r := _rule(call, versions, node_docs)) is not None]
    text = render(rules)
    return text.replace("generate_jvm_param_rules_libs.py", "generate_js_param_rules.py").replace(
        "from vendor/*-sources (the\n# libraries' own declarations and code; dossier 0033)",
        "from vendor/types-node (Node's\n# crypto / tls / WebCrypto declarations; dossier 0034)",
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
