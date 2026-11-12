"""Generate PHP call-site rules for PHP's crypto functions from php-src and the PHP manual
(dossier 0034).

Inputs (vendored, pinned): vendor/php-api-sources/<date>/ -- php-src's `*.stub.php` (the
signatures, defaults and, from 8.3, the constants each release builds its arginfo from) and
`ext/sodium/libsodium.c` at php-8.1.31 / 8.3.14 / 8.4.27 (PHP License 3.01), and the manual pages
of the functions read (CC BY 3.0) at one doc-en commit.
Outputs: params/php_rules.toml and params/php_tables_generated.json (the constants the PHP
decoders read).

- **Positions** come from the stubs' parameter names; every release must agree.
- **Meaning** of each parameter / option key is checked against its manual page.
- **Defaults** are the stubs' own (`openssl_pbkdf2(..., string $digest_algo = "sha1")`): a call
  that omits the argument implies the default, through a rule limited to that arity. A default
  that depends on configuration (`openssl_pkey_new` without options reads openssl.cnf) is not
  in a signature and is never implied.
- **Constants**: `OPENSSL_*` from the stubs' `@cvalue` (the C macro each one is: `RSA_PKCS1_OAEP_
  PADDING`); `PASSWORD_*` from the manual's constants page ("used to create new password hashes
  using the Argon2id algorithm", PASSWORD_DEFAULT "Currently is an alias for PASSWORD_BCRYPT").
- **sodium_***: each PHP function's C body (`PHP_FUNCTION(sodium_crypto_aead_aes256gcm_encrypt)`)
  calls libsodium's function of the same name without the prefix; its algorithm is what this
  scanner's own libsodium rules say (unscoped), as for the .NET bindings.

    python scripts/generate_php_param_rules.py           # write
    python scripts/generate_php_param_rules.py --check   # exit 1 if stale
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tree_sitter
import tree_sitter_php

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_jvm_param_rules_libs import render

from cbom_binary_scanner._internal.params import php_decode
from cbom_binary_scanner._internal.params.decode import decode as run_decoder
from cbom_binary_scanner._internal.params.rules import load_rules

ROOT = base.ROOT
OUT = base.PARAMS / "php_rules.toml"
OUT_TABLES = base.PARAMS / "php_tables_generated.json"


@dataclass
class Function:
    params: list[tuple[str, str]]  # (name, default text or "")


def read_stubs(directory: Path) -> tuple[dict[str, Function], dict[str, str]]:
    """Functions (name -> parameters with defaults) and constants (name -> `@cvalue` macro)."""
    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_php.language_php()))
    functions: dict[str, Function] = {}
    constants: dict[str, str] = {}
    for path in sorted(directory.glob("*.stub.php")):
        source = path.read_bytes()
        tree = parser.parse(source)
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type == "function_definition":
                name = (node.child_by_field_name("name").text or b"").decode()  # type: ignore[union-attr]
                params = []
                for p in node.child_by_field_name("parameters").named_children:  # type: ignore[union-attr]
                    var = next((c for c in p.named_children if c.type == "variable_name"), None)
                    default = p.child_by_field_name("default_value")
                    if var is not None:
                        params.append((
                            (var.text or b"").decode().lstrip("$"),
                            (default.text or b"").decode() if default is not None else "",
                        ))  # fmt: skip
                functions[name] = Function(params)
        text = source.decode("utf-8")
        for m in re.finditer(r"@cvalue\s+(\w+)\s*\*/\s*const\s+(\w+)\s*=", text):
            constants[m.group(2)] = m.group(1)
    return functions, constants


def _manual(root: Path) -> dict[str, str]:
    """Manual page -> its text, tags dropped and whitespace collapsed."""
    out = {}
    for path in sorted((root / "manual").glob("*.xml")):
        text = re.sub(r"<[^>]+>", " ", path.read_text(encoding="utf-8"))
        out[path.stem] = re.sub(r"\s+", " ", text)
    return out


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class M:
    field: str
    decode: str
    unit: str = ""
    evidence: str = ""  # in the function's manual page (or `page`)
    page: str = ""


@dataclass(frozen=True)
class Call:
    function: str
    page: str  # its manual page
    params: Mapping[str, tuple[M, ...]]  # a parameter (or "param.key") -> meanings
    algorithm: str = ""
    operation: str = ""
    defaults: tuple[str, ...] = ()  # parameters whose stub default is implied when omitted


def m(field: str, decode: str, unit: str = "", evidence: str = "", page: str = "") -> tuple[M, ...]:
    return (M(field, decode, unit, evidence, page),)


_SSL = "node_openssl_name"  # PHP hands these names to OpenSSL, as Node does
_CSR = "openssl__functions__openssl-csr-new"
_CIPHER = {
    "cipher_algo": m("algorithm", _SSL, evidence=r"The cipher method"),
    "tag_length": m("tag_size", "c_size", "bytes", r"length of the authentication tag"),
}
_OPENSSL_RSA = {"padding": m("padding", "php_rsa_padding", evidence=r"padding")}

_DIGEST_ALGOS = r"one of these Digest Algorithms"
_HASH_NAME = r"Name of selected hashing algorithm"
_CRYPT, _CONSTS = "strings__functions__crypt", "password__constants"
_BCRYPT_COST = r"base-2 logarithm of the iteration count"
_TIME_COST = r"time_cost .{0,10} Number of iterations"
_THREADS = r"threads .{0,10} Number of threads"

CALLS: tuple[Call, ...] = (
    Call("openssl_encrypt", "openssl__functions__openssl-encrypt", _CIPHER, operation="encrypt"),
    # decryption takes the tag itself, not its length
    Call(
        "openssl_decrypt",
        "openssl__functions__openssl-decrypt",
        {"cipher_algo": _CIPHER["cipher_algo"]},
        operation="decrypt",
    ),
    Call(
        "openssl_pkey_new",
        "openssl__functions__openssl-pkey-new",
        {
            "options.private_key_bits": m(
                "key_size", "c_size", "bits", r"how many bits should be used", _CSR
            ),
            "options.private_key_type": m(
                "algorithm", "php_key_type", evidence=r"type of private key to create", page=_CSR
            ),
            "options.curve_name": m(
                "curve", "node_curve", evidence=r"openssl_get_curve_names", page=_CSR
            ),
            "options.digest_alg": m("hash_algorithm", _SSL, evidence=r"digest_alg", page=_CSR),
        },
        operation="keygen",
    ),
    Call(
        "openssl_pbkdf2",
        "openssl__functions__openssl-pbkdf2",
        {
            "key_length": m("output_size", "c_size", "bytes", r"Length of desired output key"),
            "iterations": m("iterations", "c_size", evidence=r"number of iterations desired"),
            "digest_algo": m("hash_algorithm", _SSL, evidence=r"digest_algo"),
        },
        algorithm="PBKDF2",
        operation="derive",
        defaults=("digest_algo",),
    ),
    Call(
        "openssl_sign",
        "openssl__functions__openssl-sign",
        {"algorithm": m("hash_algorithm", "php_openssl_algo", evidence=_DIGEST_ALGOS)},
        operation="sign",
        defaults=("algorithm",),
    ),
    Call(
        "openssl_public_encrypt",
        "openssl__functions__openssl-public-encrypt",
        _OPENSSL_RSA,
        algorithm="RSA",
        operation="encrypt",
        defaults=("padding",),
    ),
    Call(
        "openssl_private_decrypt",
        "openssl__functions__openssl-private-decrypt",
        _OPENSSL_RSA,
        algorithm="RSA",
        operation="decrypt",
        defaults=("padding",),
    ),
    Call(
        "openssl_digest",
        "openssl__functions__openssl-digest",
        {"digest_algo": m("algorithm", _SSL, evidence=r"The digest method")},
        operation="digest",
    ),
    Call(
        "hash",
        "hash__functions__hash",
        {"algo": m("algorithm", _SSL, evidence=_HASH_NAME)},
        operation="digest",
    ),
    Call(
        "hash_hmac",
        "hash__functions__hash-hmac",
        {"algo": m("hash_algorithm", _SSL, evidence=_HASH_NAME)},
        algorithm="HMAC",
        operation="mac",
    ),
    Call(
        "hash_pbkdf2",
        "hash__functions__hash-pbkdf2",
        {
            "algo": m("hash_algorithm", _SSL, evidence=_HASH_NAME),
            "iterations": m("iterations", "c_size", evidence=r"number of internal iterations"),
        },
        algorithm="PBKDF2",
        operation="derive",
    ),
    Call(
        "password_hash",
        "password__functions__password-hash",
        {
            "algo": m("algorithm", "php_password_algo", evidence=r"algorithm to create the hash"),
            # bcrypt's cost is the base-2 logarithm of the iteration count (the crypt page)
            "options.cost": m("iterations", "pow2", evidence=_BCRYPT_COST, page=_CRYPT),
            "options.memory_cost": m(
                "memory_cost",
                "kib_bytes",
                "bytes",
                r"memory_cost.{0,80}(kibibytes|KiB)",
                "password__constants",
            ),
            "options.time_cost": m("iterations", "c_size", evidence=_TIME_COST, page=_CONSTS),
            "options.threads": m("parallelism", "c_size", evidence=_THREADS, page=_CONSTS),
        },
        operation="derive",
    ),
    Call("md5", "strings__functions__md5", {}, algorithm="MD5", operation="digest"),
    Call("sha1", "strings__functions__sha1", {}, algorithm="SHA-1", operation="digest"),
)

_SODIUM_PWHASH = {
    "opslimit": m("iterations", "php_sodium_limit", evidence=r"opslimit"),
    "memlimit": m("memory_cost", "php_sodium_limit", "bytes", r"memlimit"),
    "algo": m("algorithm", "php_sodium_alg", evidence=r"algo"),
    "length": m("output_size", "c_size", "bytes", r"length"),
}


# --------------------------------------------------------------------------- building


def _found(pattern: str, text: str) -> bool:
    return re.search(pattern.replace(" ", r"\s*"), text, re.I | re.S) is not None


def _rules(
    call: Call, versions: dict[str, dict[str, Function]], manual: dict[str, str]
) -> list[dict[str, Any]]:
    present = [v for v, fns in versions.items() if call.function in fns]
    if not present:
        raise ValueError(f"{call.function}: in no vendored release")
    if call.page not in manual:
        raise ValueError(f"{call.function}: manual page {call.page} not vendored")
    params: list[dict[str, Any]] = []
    for key, meanings in call.params.items():
        name, _, sub = key.partition(".")
        positions = set()
        for v in present:
            names = [n for n, _ in versions[v][call.function].params]
            if name not in names:
                raise ValueError(f"{v} {call.function}: no parameter {name!r}")
            positions.add(names.index(name) + 1)
        if len(positions) != 1:
            raise ValueError(f"{call.function}: {name!r} at {sorted(positions)}")
        position = positions.pop()
        for meaning in meanings:
            page = manual.get(meaning.page or call.page, "")
            if meaning.evidence and not _found(meaning.evidence, page):
                raise ValueError(f"{call.function} {key}: {meaning.evidence!r} not in the manual")
            entry: dict[str, Any] = {"field": meaning.field, "decode": meaning.decode}
            if sub:
                entry = {"arg": -1, "keyword": f"{position}.{sub}", **entry}
            else:
                entry = {"arg": position, "keyword": name, **entry}  # a named argument too
            if meaning.unit:
                entry["unit"] = meaning.unit
            params.append(entry)
    rule: dict[str, Any] = {
        "id": f"php.{call.function}", "symbols": [call.function], "param": params,
        "note": f"php-src {', '.join(present)}; manual: {call.page}",
    }  # fmt: skip
    if call.algorithm:
        rule["algorithm"] = call.algorithm
    if call.operation:
        rule["operation"] = call.operation
    out = [rule]
    for name in call.defaults:  # the stub's default, implied when the call omits the argument
        out.extend(_default_rules(call, name, rule, versions, present))
    return out


def _default_rules(
    call: Call,
    name: str,
    rule: dict[str, Any],
    versions: dict[str, dict[str, Function]],
    present: list[str],
) -> list[dict[str, Any]]:
    defaults = set()
    position = 0
    for v in present:
        params = versions[v][call.function].params
        names = [n for n, _ in params]
        position = names.index(name) + 1
        defaults.add(params[position - 1][1])
    if len(defaults) != 1 or "" in defaults:
        raise ValueError(f"{call.function}: {name!r} defaults {defaults}")
    text = defaults.pop()
    value: dict[str, object] = (
        {"str": text.strip("\"'")} if re.fullmatch(r"(['\"]).*\1", text) else {"name": text}
    )
    out = []
    for meaning in call.params[name]:
        decoded = run_decoder(meaning.decode, [value], None)  # type: ignore[arg-type]
        if len(decoded) != 1:
            raise ValueError(f"{call.function}: default {text!r} of {name!r} does not decode")
        implied = {"implies": {meaning.field: str(decoded[0])}}
        for arity in range(1, position):  # every call that stops before the parameter
            out.append({
                **{k: v for k, v in rule.items() if k not in ("id", "param", "note")},
                "id": f"{rule['id']}.default_{name}.{arity}", "arity": arity, **implied,
                "note": f"the stub's default `{name} = {text}` (php-src {', '.join(present)})",
            })  # fmt: skip
    return out


def _sodium_rules(
    root: Path, versions: dict[str, dict[str, Function]], manual: dict[str, str]
) -> list[dict[str, Any]]:
    """`sodium_crypto_*`: the libsodium function its C body calls, read through the scanner's own
    libsodium rules (unscoped, as for the .NET bindings)."""
    algorithms: dict[str, set[str]] = {}
    operations: dict[str, set[str]] = {}
    for r in load_rules("c").rules:
        if r.id.startswith("sodium.") and not r.library_abi:
            for s in r.symbols:
                if r.algorithm:
                    algorithms.setdefault(s, set()).add(r.algorithm)
                if r.operation:
                    operations.setdefault(s, set()).add(r.operation)
    rules = []
    names = sorted({n for fns in versions.values() for n in fns if n.startswith("sodium_crypto_")})
    for name in names:
        target = name.removeprefix("sodium_")
        present = [v for v, fns in versions.items() if name in fns]
        for v in present:
            glue = (root / v / "libsodium.c").read_text(encoding="utf-8")
            body = re.search(rf"PHP_FUNCTION\({name}\)\s*\{{(.*?)\n\}}", glue, re.S)
            if body is None or not re.search(rf"\b{target}\s*\(", body.group(1)):
                break
        else:
            found = algorithms.get(target, set())
            pwhash = target.startswith("crypto_pwhash") and "str_verify" not in target
            if len(found) != 1 and not (pwhash and target == "crypto_pwhash"):
                continue  # crypto_pwhash names its algorithm by its `algo` argument
            rule: dict[str, Any] = {
                "id": f"php.{name}", "symbols": [name],
                "note": f"php-src {', '.join(present)}: PHP_FUNCTION({name}) calls {target}",
            }  # fmt: skip
            if len(found) == 1:
                rule["algorithm"] = found.pop()
            ops = operations.get(target, set())
            if len(ops) == 1:
                rule["operation"] = ops.pop()
            if pwhash:
                rule["param"] = _sodium_pwhash_params(name, versions, present, manual)
            rules.append(rule)
    return rules


def _sodium_pwhash_params(
    name: str, versions: dict[str, dict[str, Function]], present: list[str], manual: dict[str, str]
) -> list[dict[str, Any]]:
    page = manual["sodium__functions__sodium-crypto-pwhash"]
    out = []
    for param, meanings in _SODIUM_PWHASH.items():
        positions = set()
        for v in present:
            names = [n for n, _ in versions[v][name].params]
            if param in names:
                positions.add(names.index(param) + 1)
        if len(positions) != 1:
            continue
        for meaning in meanings:
            if meaning.evidence and not _found(meaning.evidence, page):
                raise ValueError(f"{name} {param}: {meaning.evidence!r} not in the manual")
            entry: dict[str, Any] = {"arg": next(iter(positions)), "keyword": param,
                                     "field": meaning.field, "decode": meaning.decode}  # fmt: skip
            if meaning.unit:
                entry["unit"] = meaning.unit
            out.append(entry)
    return out


def _tables(constants: dict[str, dict[str, str]], manual: dict[str, str]) -> dict[str, Any]:
    """The decoders' tables: `@cvalue` macros (the releases that declare them must agree),
    OpenSSL key types, and the password algorithm constants from the manual."""
    merged: dict[str, str] = {}
    for v, table in constants.items():
        for name, macro in table.items():
            if merged.setdefault(name, macro) != macro:
                raise ValueError(f"{name}: {macro} in {v}, {merged[name]} elsewhere")
    page = manual["password__constants"]
    password: dict[str, str] = {}
    for name, algorithm in (("PASSWORD_BCRYPT", "bcrypt"), ("PASSWORD_ARGON2I", "Argon2i"),
                            ("PASSWORD_ARGON2ID", "Argon2id")):  # fmt: skip
        evidence = (
            "the CRYPT_BLOWFISH algorithm"
            if algorithm == "bcrypt"
            else f"the {algorithm} algorithm"
        )
        if not _found(rf"{name} is used to create new password hashes using {evidence}", page):
            raise ValueError(f"{name}: the manual does not say {evidence}")
        password[name] = algorithm
    if not _found(r"PASSWORD_DEFAULT .{0,900}Currently is an alias for PASSWORD_BCRYPT", page):
        raise ValueError("PASSWORD_DEFAULT: the manual no longer says it is PASSWORD_BCRYPT")
    password["PASSWORD_DEFAULT"] = password["PASSWORD_BCRYPT"]
    return {
        "_generated_by": "scripts/generate_php_param_rules.py (dossier 0034)",
        "cvalue": dict(sorted(merged.items())),
        "password": password,
    }


def build() -> tuple[str, str]:
    root = base._latest("php-api-sources")
    versions: dict[str, dict[str, Function]] = {}
    constants: dict[str, dict[str, str]] = {}
    for d in sorted(p for p in root.iterdir() if p.name.startswith("php-")):
        versions[d.name], constants[d.name] = read_stubs(d)
    manual = _manual(root)
    tables = _tables(constants, manual)
    php_decode.use_tables(tables)  # the stubs' defaults decode with the tables being written
    rules: list[dict[str, Any]] = []
    for call in CALLS:
        rules += _rules(call, versions, manual)
    rules += _sodium_rules(root, versions, manual)
    text = (
        render(rules)
        .replace("generate_jvm_param_rules_libs.py", "generate_php_param_rules.py")
        .replace(
            "from vendor/*-sources (the\n# libraries' own declarations and code; dossier 0033)",
            "from vendor/php-api-sources (php-src\n# stubs and the PHP manual; dossier 0034)",
        )
    )
    return text, json.dumps(tables, indent=1) + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if an output is stale")
    args = parser.parse_args(argv)
    outputs = dict(zip((OUT, OUT_TABLES), build(), strict=True))
    stale = [p for p, t in outputs.items() if not p.is_file() or p.read_text("utf-8") != t]
    if args.check:
        for p in stale:
            print(f"stale: {p.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for p, t in outputs.items():
        p.write_text(t, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name} ({outputs[OUT].count('[[rule]]')} rules), {OUT_TABLES.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
