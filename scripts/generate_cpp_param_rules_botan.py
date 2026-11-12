"""Generate the Botan 3 call-site parameter rules (dossier 0031).

Inputs (vendored, pinned): vendor/botan-api-headers/<date>/<tag>/botan-headers.h (Botan 3.0.0,
3.4.0, 3.6.1, 3.10.0, 3.14.1; BSD-2-Clause) and the KB's Botan API roles
(`Cpp/crypto_api_spec/botan_crypto_api_spec.csv`).
Outputs: params/cpp_rules_botan.toml, params/botan_tables_generated.json.

Rules are on qualified C++ names (`Botan::Cipher_Mode::create`, constructors as
`Botan::RSA_PrivateKey::RSA_PrivateKey`); arguments count the declared parameters (the engine
regroups machine words into them, `params/cpp_abi.py`). Every rule's parameter is checked against
each release's declaration: the class's function with that many parameters must exist, and the
parameter read must have the expected type -- an overload that does not fit is not read (the rule
carries `arity`, so another overload of the same name never matches).

    python scripts/generate_cpp_param_rules_botan.py           # write
    python scripts/generate_cpp_param_rules_botan.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base

ROOT = base.ROOT
PARAMS = base.PARAMS
RULES_OUT = PARAMS / "cpp_rules_botan.toml"
TABLES_OUT = PARAMS / "botan_tables_generated.json"


@dataclass(frozen=True)
class P:
    arg: int
    field: str
    decode: str
    type_has: str  # a substring the declared type must contain
    unit: str = ""
    with_arg: int = 0


@dataclass(frozen=True)
class Api:
    cls: str  # "" for a free function in namespace Botan
    func: str
    arity: int
    params: tuple[P, ...] = ()
    algorithm: str = ""
    operation: str = ""
    kb: str = ""  # the KB's dotted name, when it differs from Botan.<cls>.<func>


SV = "string_view"
NAME = (
    P(1, "algorithm", "botan_algorithm", SV),
    P(1, "mode", "botan_mode", SV),
    P(1, "padding", "botan_padding", SV),
    P(1, "key_size", "botan_key_size", SV, "bits"),
    P(1, "hash_algorithm", "botan_hash", SV),
)


def PADDING(arg: int) -> tuple[P, ...]:
    return (P(arg, "padding", "botan_padding", SV), P(arg, "hash_algorithm", "botan_hash", SV))


APIS: list[Api] = []
for cls in (
    "BlockCipher",
    "StreamCipher",
    "Cipher_Mode",
    "AEAD_Mode",
    "HashFunction",
    "MessageAuthenticationCode",
    "KDF",
    "PBKDF",
    "PasswordHashFamily",
):
    for func in ("create", "create_or_throw"):
        arity = 3 if cls in ("Cipher_Mode", "AEAD_Mode") else 2
        APIS.append(Api(cls, func, arity, NAME))
APIS += [
    Api("EC_Group", "EC_Group", 1, (P(1, "curve", "botan_curve", SV),), kb="Botan.EC_Group"),
    Api("EC_Group", "from_name", 1, (P(1, "curve", "botan_curve", SV),)),
    Api(
        "",
        "create_private_key",
        4,
        (
            P(1, "algorithm", "botan_algorithm", SV),
            P(3, "key_size", "botan_key_bits", SV, "bits"),
            P(3, "curve", "botan_key_curve", SV),
        ),
        operation="keygen",
    ),
    Api(
        "",
        "create_ec_private_key",
        3,
        (P(1, "algorithm", "botan_algorithm", SV),),
        operation="keygen",
    ),
    Api("PK_Signer", "PK_Signer", 5, PADDING(3), operation="sign", kb="Botan.PK_Signer"),
    Api("PK_Verifier", "PK_Verifier", 4, PADDING(2), operation="verify", kb="Botan.PK_Verifier"),
    Api(
        "PK_Encryptor_EME",
        "PK_Encryptor_EME",
        4,
        PADDING(3),
        operation="encrypt",
        kb="Botan.PK_Encryptor_EME",
    ),
    Api(
        "PK_Decryptor_EME",
        "PK_Decryptor_EME",
        4,
        PADDING(3),
        operation="decrypt",
        kb="Botan.PK_Decryptor_EME",
    ),
    Api(
        "RSA_PrivateKey",
        "RSA_PrivateKey",
        3,
        (P(2, "key_size", "c_size", "size_t", "bits"),),
        "RSA",
        "keygen",
        kb="Botan.RSA_PrivateKey",
    ),
    Api(
        "Argon2",
        "Argon2",
        4,
        (
            P(1, "algorithm", "argon2_type", "uint8_t"),
            P(2, "memory_cost", "kib_bytes", "size_t", "bytes"),
            P(3, "iterations", "int", "size_t"),
            P(4, "parallelism", "int", "size_t"),
        ),
        operation="derive",
        kb="Botan.Argon2",
    ),
    Api(
        "Scrypt",
        "Scrypt",
        3,
        (
            P(1, "iterations", "int", "size_t"),
            P(1, "memory_cost", "scrypt_memory", "size_t", "bytes", with_arg=2),
            P(3, "parallelism", "int", "size_t"),
        ),
        "scrypt",
        "derive",
        kb="Botan.Scrypt",
    ),
    Api(
        "PBKDF2",
        "PBKDF2",
        2,
        (P(2, "iterations", "int", "size_t"),),
        "PBKDF2",
        "derive",
        kb="Botan.PBKDF2",
    ),
]
# Constructors whose class names the algorithm; parameters are objects (an RNG, a group, a key).
_KEY_CLASSES = {
    "DH": "DH",
    "DSA": "DSA",
    "ECDSA": "ECDSA",
    "ECDH": "ECDH",
    "Ed25519": "Ed25519",
    "X25519": "X25519",
    "Curve25519": "X25519",
    "RSA": "RSA",
}
NAMED: list[tuple[str, str, str, str]] = []  # (class, algorithm, operation, kb name)
for prefix, algorithm in _KEY_CLASSES.items():
    for kind, operation in (("PrivateKey", "keygen"), ("PublicKey", "")):
        if (prefix, kind) != ("RSA", "PrivateKey"):  # RSA_PrivateKey has its size rule above
            NAMED.append((f"{prefix}_{kind}", algorithm, operation, f"Botan.{prefix}_{kind}"))
NAMED += [
    ("PKCS5_PBKDF2", "PBKDF2", "derive", "Botan.PKCS5_PBKDF2"),
    ("AutoSeeded_RNG", "RNG", "generate", "Botan.AutoSeeded_RNG"),
]

# KB decision points with no parameter at the call, each with why.
NO_PARAMETER = {
    "Botan.AEAD_Mode.set_key": "the key bytes: data; the algorithm is read at create",
    "Botan.AEAD_Mode.start": "the nonce: data; the algorithm is read at create",
    "Botan.BlockCipher.set_key": "the key bytes: data; the algorithm is read at create",
    "Botan.Cipher_Mode.set_key": "the key bytes: data; the algorithm is read at create",
    "Botan.Cipher_Mode.start": "the nonce: data; the algorithm is read at create",
    "Botan.MessageAuthenticationCode.set_key": "the key bytes: data; read at create",
    "Botan.MessageAuthenticationCode.start": "the nonce: data; read at create",
    "Botan.StreamCipher.set_iv": "the IV: data; the algorithm is read at create",
    "Botan.StreamCipher.set_key": "the key bytes: data; the algorithm is read at create",
    "Botan.Tweakable_Block_Cipher.set_tweak": "the tweak: data",
    "Botan.PBKDF.get_pbkdf": "deprecated alias of PBKDF::create (removed in Botan 3)",
    "Botan.PBKDF.get_s2k": "deprecated alias of PBKDF::create (removed in Botan 3)",
    "Botan.PK_KEM_Decryptor": "the KDF name; the algorithm is the key's, read where it was made",
    "Botan.PK_KEM_Encryptor": "the KDF name; the algorithm is the key's, read where it was made",
    "Botan.PK_Key_Agreement": "the KDF name; the algorithm is the key's, read where it was made",
    "Botan.load_private_key": "the key is data (DER / PEM)",
    "Botan.load_public_key": "the key is data (DER / PEM)",
    "Botan.System_RNG": "no declared constructor: built inline, no call (the static scan names it)",
}


# --------------------------------------------------------------------------- declarations


def _strip(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def _body(text: str, open_at: int) -> str:
    depth = 0
    for i in range(open_at, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[open_at : i + 1]
    return text[open_at:]


def _split_top(params: str) -> list[str]:
    depth, part, out = 0, "", []
    for ch in params:
        depth += ch in "<({"
        depth -= ch in ">)}"
        if ch == "," and depth == 0:
            out.append(part)
            part = ""
        else:
            part += ch
    if part.strip():
        out.append(part)
    return [p.strip() for p in out if p.strip() and p.strip() != "void"]


def declarations(text: str, cls: str, func: str) -> list[list[str]]:
    """Every declaration of `cls::func` (or the free function `func`) -> its parameter types."""
    scope = text
    if cls:
        # `class BOTAN_PUBLIC_API(3, 0) Cipher_Mode`, `class Q_CORE_EXPORT QCryptographicHash`,
        # `namespace QPasswordDigestor` -- any all-caps export macros before the name.
        found = []
        macros = r"(?:[A-Z_][A-Z0-9_]*(?:\([^)]*\))?\s+)*"
        head = rf"\b(?:class|struct|namespace)\s+{macros}{cls}\b[^;{{]*\{{"
        for m in re.finditer(head, text):
            found.append(_body(text, m.end() - 1))
        scope = "\n".join(found)
    out = []
    for m in re.finditer(rf"(?<![\w~:]){re.escape(func)}\s*\(", scope):
        depth, i = 1, m.end()
        while i < len(scope) and depth:
            depth += {"(": 1, ")": -1}.get(scope[i], 0)
            i += 1
        params = _split_top(scope[m.end() : i - 1])
        out.append([re.sub(r"\s*=.*$", "", p) for p in params])
    return out


# --------------------------------------------------------------------------- rules


def qname(api: Api) -> str:
    return f"Botan::{api.cls}::{api.func}" if api.cls else f"Botan::{api.func}"


def build(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    releases = {
        d.name: _strip((d / "botan-headers.h").read_text(encoding="utf-8"))
        for d in sorted(root.iterdir())
        if (d / "botan-headers.h").is_file()
    }
    rules, report = [], []
    for api in APIS:
        fits = []
        for tag, text in releases.items():
            decls = [d for d in declarations(text, api.cls, api.func) if len(d) == api.arity]
            if not decls:
                continue
            for p in api.params:
                typed = [d[p.arg - 1] for d in decls]
                if not any(p.type_has in t for t in typed):
                    raise ValueError(
                        f"{tag} {qname(api)}: no overload with {p.type_has} at {p.arg}"
                    )
                # Botan's name decoders read only string values: another overload with the same
                # count (EC_Group(std::vector ber)) yields nothing. A number read must not be able
                # to come from an overload whose parameter there is something else.
                if not p.decode.startswith("botan_") and any(p.type_has not in t for t in typed):
                    raise ValueError(f"{tag} {qname(api)}: parameter {p.arg} is {typed}")
            fits.append(tag)
        if not fits:
            raise ValueError(f"{qname(api)} with {api.arity} parameters: in no vendored release")
        report.append(f"{qname(api)}/{api.arity}: {', '.join(fits)}")
        rule: dict[str, Any] = {
            "id": f"botan.{api.cls or 'ns'}.{api.func}.{api.arity}",
            "symbols": [qname(api)],
            "arity": api.arity,
        }
        if api.algorithm:
            rule["algorithm"] = api.algorithm
        if api.operation:
            rule["operation"] = api.operation
        rule["param"] = [
            {"arg": p.arg, "field": p.field, "decode": p.decode}
            | ({"unit": p.unit} if p.unit else {})
            | ({"with_arg": p.with_arg} if p.with_arg else {})
            for p in api.params
        ]
        rules.append(rule)
    for cls, algorithm, operation, _ in NAMED:
        if not any(declarations(t, cls, cls) for t in releases.values()):
            raise ValueError(f"Botan::{cls}: no constructor in any vendored release")
        rule = {"id": f"botan.{cls}", "symbols": [f"Botan::{cls}::{cls}"], "algorithm": algorithm}
        if operation:
            rule["operation"] = operation
        rules.append(rule)
    return rules, report


def kb_names() -> dict[str, str]:
    """KB dotted name -> the qualified name a rule uses."""
    out = {}
    for api in APIS:
        out[api.kb or ("Botan." + (f"{api.cls}." if api.cls else "") + api.func)] = qname(api)
    for cls, _, _, kb in NAMED:
        out[kb] = f"Botan::{cls}::{cls}"
    return out


def render(rules: list[dict[str, Any]]) -> str:
    lines = [
        "# GENERATED by scripts/generate_cpp_param_rules_botan.py from vendor/botan-api-headers",
        "# (dossier 0031). Symbols are qualified C++ names; `arity` picks the overload.",
        "",
    ]
    for rule in rules:
        lines += ["[[rule]]", f"id = {base._toml_value(rule['id'])}", 'origin = "botan-headers"']
        for key in ("algorithm", "operation", "symbols", "arity"):
            if key in rule:
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for p in rule.get("param", []):
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print the releases each rule fits")
    args = parser.parse_args(argv)
    rules, report = build(base._latest("botan-api-headers"))
    kb = base._latest("qs-knowledge-base") / "Cpp" / "crypto_api_spec" / "botan_crypto_api_spec.csv"
    with open(kb, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    decisions = sorted({r["function_name"] for r in rows if r["role"] == "decision_point"})
    names = kb_names()
    missing = [d for d in decisions if d not in names and d not in NO_PARAMETER]
    if missing:
        raise ValueError(f"KB decision points with neither a rule nor a reason: {missing}")
    document = {
        "generated_by": "scripts/generate_cpp_param_rules_botan.py (dossier 0031)",
        "botan_api": sorted({names.get(r["function_name"], r["function_name"]) for r in rows}),
        "botan_decisions": sorted(names[d] for d in decisions if d in names),
        "kb_names": names,
        "no_parameter": {k: v for k, v in NO_PARAMETER.items() if k in decisions},
    }
    if args.report:
        for line in report:
            print("  " + line, file=sys.stderr)
    outputs = (
        (RULES_OUT, render(rules)),
        (TABLES_OUT, json.dumps(document, indent=1, sort_keys=True) + "\n"),
    )
    stale = [p for p, t in outputs if not p.is_file() or p.read_text(encoding="utf-8") != t]
    if args.check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs:
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {RULES_OUT.name} ({len(rules)} rules), {TABLES_OUT.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
