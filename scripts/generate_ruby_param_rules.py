"""Generate Ruby call-site rules for the openssl and digest libraries from ruby/rbs and
ruby/openssl (dossier 0034).

Inputs (vendored, pinned): vendor/ruby-api-sources/<date>/ -- ruby/rbs's `openssl.rbs` and
`digest.rbs` (v3.4.4, v4.2.0: every method's positional and keyword parameters, with the RDoc
Ruby's own sources carry) and ruby/openssl's `lib/openssl/pkey.rb` and C sources (v3.3.0,
v4.0.2); BSD-2-Clause.
Outputs: params/ruby_rules.toml and params/ruby_tables_generated.json.

- **Positions / keywords** come from the RBS signatures (every overload, `|` lines included);
  a parameter must sit at one position (or be the same keyword) wherever it is declared, in
  both rbs releases.
- **Meaning** is checked against the method's RDoc ("The string must contain a valid cipher
  name", "`size` : The desired key size in bits").
- **Digest classes** (`OpenSSL::Digest::SHA256`, `Digest::SHA256`): each class the RBS declares
  names its algorithm; `.new` / `.digest` / `.hexdigest` / `.base64digest` on it are that
  algorithm.
- **Constants**: `OpenSSL::PKey::RSA::*_PADDING` values from `lib/openssl/pkey.rb` (both
  releases must agree).

    python scripts/generate_ruby_param_rules.py           # write
    python scripts/generate_ruby_param_rules.py --check   # exit 1 if stale
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_jvm_param_rules_libs import render

from cbom_binary_scanner._internal.params import ruby_decode
from cbom_binary_scanner._internal.params.decode import decode as run_decoder

ROOT = base.ROOT
OUT = base.PARAMS / "ruby_rules.toml"
OUT_TABLES = base.PARAMS / "ruby_tables_generated.json"


# --------------------------------------------------------------------------- the RBS reader


@dataclass
class Overload:
    positional: list[tuple[str, str]]  # (name or "", type)
    keywords: dict[str, str]


@dataclass
class Method:
    overloads: list[Overload] = field(default_factory=list)
    doc: str = ""


def _split(text: str) -> list[str]:
    depth, part, out = 0, "", []
    for ch in text:
        depth += ch in "([{"
        depth -= ch in ")]}"
        if ch == "," and depth == 0:
            out.append(part)
            part = ""
        else:
            part += ch
    return [*out, part] if part.strip() else out


def _overload(text: str) -> Overload | None:
    m = re.match(r"\s*(?:\[[^\]]*\]\s*)?\((.*)\)\s*(?:\{.*\}\s*)?->", text, re.S)
    if m is None:
        m = re.match(r"\s*\(\)\s*", text)
        return Overload([], {}) if m else None
    positional: list[tuple[str, str]] = []
    keywords: dict[str, str] = {}
    for raw in _split(m.group(1)):
        p = raw.strip()
        if not p or p.startswith(("*", "&")):
            continue
        kw = re.match(r"\??(\w+):\s*(.+)$", p)
        if kw and not re.match(r"\??\w+::", p):
            keywords[kw.group(1)] = kw.group(2).strip()
            continue
        p = p.lstrip("?").strip()
        named = re.match(r"(.+?)\s+([a-z_]\w*)$", p)
        positional.append((named.group(2), named.group(1)) if named else ("", p))
    return Overload(positional, keywords)


def read_rbs(text: str) -> dict[tuple[str, str], Method]:
    """(owner path, `name` or `self.name`) -> its overloads and RDoc."""
    lines = text.splitlines()
    stack: list[tuple[int, str]] = []
    out: dict[tuple[str, str], Method] = {}
    doc: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        if stripped.startswith("#"):
            doc.append(stripped.lstrip("#").strip())
            i += 1
            continue
        opened = re.match(r"(class|module)\s+([A-Z]\w*(?:::[A-Z]\w*)*)", stripped)
        if opened and not stripped.endswith(" end"):
            stack.append((indent, opened.group(2)))
            # every declared class, also one with no methods of its own (`class Digest::SHA256
            # < Digest::Base` inherits them)
            out.setdefault(("::".join(n for _, n in stack), "<class>"), Method())
            doc = []
            i += 1
            continue
        if stripped == "end" and stack and stack[-1][0] == indent:
            stack.pop()
            doc = []
            i += 1
            continue
        d = re.match(r"def\s+(self\.)?([\w!?=]+):\s*(.*)$", stripped)
        if d:
            signature = d.group(3)
            while signature.count("(") > signature.count(")") or (
                i + 1 < len(lines) and lines[i + 1].strip().startswith("|")
            ):
                i += 1
                signature += " " + lines[i].strip()
            name = f"{'self.' if d.group(1) else ''}{d.group(2)}"
            owner = "::".join(n for _, n in stack)
            method = out.setdefault((owner, name), Method())
            for part in _split_alternatives(signature):
                parsed = _overload(part)
                if parsed is not None:
                    method.overloads.append(parsed)
            method.doc += " " + re.sub(r"\s+", " ", " ".join(doc))
        if stripped:
            doc = []
        i += 1
    return out


def _split_alternatives(signature: str) -> list[str]:
    depth, part, out = 0, "", []
    for ch in signature:
        depth += ch in "([{"
        depth -= ch in ")]}"
        if ch == "|" and depth == 0:
            out.append(part)
            part = ""
        else:
            part += ch
    return [*out, part]


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class M:
    field: str
    decode: str
    unit: str = ""
    evidence: str = ""


@dataclass(frozen=True)
class Call:
    symbols: tuple[str, ...]  # the callee names the facts write
    owner: str  # the RBS owner path
    method: str  # `new` reads `initialize`; `self.x` a singleton method
    params: Mapping[str, tuple[M, ...]]  # a positional name, "#<n>" (unnamed), or "key:"
    algorithm: str = ""
    operation: str = ""


def m(field: str, decode: str, unit: str = "", evidence: str = "") -> tuple[M, ...]:
    return (M(field, decode, unit, evidence),)


_SSL = "node_openssl_name"
_PKEY_MAKERS = (
    "OpenSSL::PKey::RSA.new", "OpenSSL::PKey::RSA.generate", "OpenSSL::PKey::EC.generate",
    "OpenSSL::PKey::DSA.generate", "OpenSSL::PKey.generate_key", "OpenSSL::PKey.read",
)  # fmt: skip
_CTX = ("OpenSSL::SSL::SSLContext.new",)
_CIPHER = ("OpenSSL::Cipher.new",)
_KEY_BITS = r"`size` : The desired key size in bits"

CALLS: tuple[Call, ...] = (
    Call(_CIPHER, "OpenSSL::Cipher", "initialize",
         {"cipher_name": m("algorithm", _SSL, evidence=r"must contain a valid cipher name")},
         operation="encrypt"),
    Call(tuple(f"{c}#auth_tag_len=" for c in _CIPHER), "OpenSSL::Cipher", "auth_tag_len=",
         {"#1": m("tag_size", "c_size", "bytes", r"authentication tag")}),
    Call(tuple(f"{c}#iv_len=" for c in _CIPHER), "OpenSSL::Cipher", "iv_len=",
         {"#1": m("nonce_size", "c_size", "bytes", r"IV length")}),
    Call(("OpenSSL::PKey::RSA.generate",), "OpenSSL::PKey::RSA", "self.generate",
         {"size": m("key_size", "c_size", "bits", _KEY_BITS)}, algorithm="RSA", operation="keygen"),
    Call(("OpenSSL::PKey::RSA.new",), "OpenSSL::PKey::RSA", "initialize",
         {"key_size": m("key_size", "c_size", "bits", r"RSA.new\(size \[, exponent\]\)")},
         algorithm="RSA", operation="keygen"),
    Call(("OpenSSL::PKey::DSA.generate",), "OpenSSL::PKey::DSA", "self.generate",
         {"size": m("key_size", "c_size", "bits", r"`size` : The desired key size")},
         algorithm="DSA", operation="keygen"),
    Call(("OpenSSL::PKey::EC.generate",), "OpenSSL::PKey::EC", "self.generate",
         {"pem_or_der_or_group_or_curve_name":
          m("curve", "node_curve", evidence=r"EC.generate\(string\)")},
         algorithm="EC", operation="keygen"),
    Call(("OpenSSL::KDF.pbkdf2_hmac",), "OpenSSL::KDF", "self.pbkdf2_hmac",
         {"iterations:": m("iterations", "c_size", evidence=r"iterations"),
          "length:": m("output_size", "c_size", "bytes", r"length"),
          "hash:": m("hash_algorithm", "ruby_digest", evidence=r"hash algorithm used with HMAC")},
         algorithm="PBKDF2", operation="derive"),
    Call(("OpenSSL::KDF.scrypt",), "OpenSSL::KDF", "self.scrypt",
         {"N:": m("iterations", "c_size", evidence=r"CPU/memory cost parameter"),
          "p:": m("parallelism", "c_size", evidence=r"parallelization parameter"),
          "length:": m("output_size", "c_size", "bytes", r"length")},
         algorithm="scrypt", operation="derive"),
    Call(("OpenSSL::KDF.hkdf",), "OpenSSL::KDF", "self.hkdf",
         {"length:": m("output_size", "c_size", "bytes", r"length"),
          "hash:": m("hash_algorithm", "ruby_digest", evidence=r"hash")},
         algorithm="HKDF", operation="derive"),
    Call(("OpenSSL::PKCS5.pbkdf2_hmac",), "OpenSSL::PKCS5", "self.pbkdf2_hmac",
         {"iter": m("iterations", "c_size"), "keylen": m("output_size", "c_size", "bytes"),
          "digest": m("hash_algorithm", "ruby_digest")},
         algorithm="PBKDF2", operation="derive"),
    Call(("OpenSSL::Digest.new",), "OpenSSL::Digest", "initialize",
         {"name": m("algorithm", _SSL, evidence=r"short name\) of a supported digest algorithm")},
         operation="digest"),
    Call(("OpenSSL::Digest.digest",), "OpenSSL::Digest", "self.digest",
         {"name": m("algorithm", _SSL)}, operation="digest"),
    *(Call((f"OpenSSL::HMAC.{fn}",), "OpenSSL::HMAC", f"self.{fn}",
           {"algo": m("hash_algorithm", "ruby_digest", evidence=r"digest")},
           algorithm="HMAC", operation="mac")
      for fn in ("digest", "hexdigest", "base64digest")),
    Call(("OpenSSL::HMAC.new",), "OpenSSL::HMAC", "initialize",
         {"digest": m("hash_algorithm", "ruby_digest", evidence=r"digest algorithm to be used")},
         algorithm="HMAC", operation="mac"),
    Call(_CTX, "OpenSSL::SSL::SSLContext", "initialize", {}, algorithm="TLS"),
    *(Call(tuple(f"{c}#{setter}" for c in _CTX), "OpenSSL::SSL::SSLContext", setter,
           {"#1": m(field_, decode, evidence=evidence)})
      for setter, field_, decode, evidence in (
          ("min_version=", "tls_versions", "ruby_tls_version",
           r"lower bound on the supported SSL/TLS protocol version"),
          ("max_version=", "tls_versions", "ruby_tls_version",
           r"upper bound of the supported SSL/TLS protocol version"),
          ("ciphers=", "cipher_suites", "node_cipher_list", r"cipher"),
          ("ecdh_curves=", "tls_groups", "node_groups_list", r"curve"),
      )),
    Call(tuple(f"{c}#public_encrypt" for c in _PKEY_MAKERS), "OpenSSL::PKey::RSA",
         "public_encrypt", {"padding": m("padding", "ruby_rsa_padding", evidence=r"`padding`")},
         algorithm="RSA", operation="encrypt"),
    Call(tuple(f"{c}#private_decrypt" for c in _PKEY_MAKERS), "OpenSSL::PKey::RSA",
         "private_decrypt", {"padding": m("padding", "ruby_rsa_padding")},
         algorithm="RSA", operation="decrypt"),
    Call(tuple(f"{c}#sign" for c in _PKEY_MAKERS), "OpenSSL::PKey::PKey", "sign",
         {"digest": m("hash_algorithm", "ruby_digest")}, operation="sign"),
    Call(tuple(f"{c}#sign_pss" for c in _PKEY_MAKERS), "OpenSSL::PKey::RSA", "sign_pss",
         {"digest": m("hash_algorithm", "ruby_digest", evidence=r"Probabilistic Signature Scheme")},
         algorithm="RSA-PSS", operation="sign"),
)  # fmt: skip


# --------------------------------------------------------------------------- building


def _found(pattern: str, text: str) -> bool:
    return re.search(pattern.replace(" ", r"\s*"), text, re.I | re.S) is not None


def _rule(call: Call, releases: dict[str, dict[tuple[str, str], Method]]) -> dict[str, Any]:
    present = {v: r[(call.owner, call.method)] for v, r in releases.items()
               if (call.owner, call.method) in r}  # fmt: skip
    if not present:
        raise ValueError(f"{call.owner}#{call.method}: in no rbs release")
    params: list[dict[str, Any]] = []
    for key, meanings in call.params.items():
        entry: dict[str, Any]
        if key.endswith(":"):
            keyword = key[:-1]
            for v, method in present.items():
                if not any(keyword in o.keywords for o in method.overloads):
                    raise ValueError(f"{v} {call.owner}#{call.method}: no keyword {keyword!r}")
            base_entry: dict[str, Any] = {"arg": -1, "keyword": keyword}
        elif key.startswith("#"):
            position = int(key[1:])
            for v, method in present.items():
                if not any(len(o.positional) >= position for o in method.overloads):
                    raise ValueError(f"{v} {call.owner}#{call.method}: no argument {position}")
            base_entry = {"arg": position}
        else:
            positions = {
                [n for n, _ in o.positional].index(key) + 1
                for method in present.values()
                for o in method.overloads
                if key in [n for n, _ in o.positional]
            }
            if len(positions) != 1:
                raise ValueError(f"{call.owner}#{call.method}: {key!r} at {sorted(positions)}")
            base_entry = {"arg": positions.pop()}
        for meaning in meanings:
            if meaning.evidence:
                newest = present[max(present)].doc
                if not _found(meaning.evidence, newest):
                    raise ValueError(f"{call.owner}#{call.method} {key}: {meaning.evidence!r}")
            entry = {**base_entry, "field": meaning.field, "decode": meaning.decode}
            if meaning.unit:
                entry["unit"] = meaning.unit
            params.append(entry)
    rule: dict[str, Any] = {
        "id": f"ruby.{call.owner}.{call.method}".replace("::", "."), "symbols": list(call.symbols),
        "param": params, "note": f"rbs {', '.join(sorted(present))}: {call.owner}#{call.method}",
    }  # fmt: skip
    if call.algorithm:
        rule["algorithm"] = call.algorithm
    if call.operation:
        rule["operation"] = call.operation
    return rule


def _digest_class_rules(releases: dict[str, dict[tuple[str, str], Method]]) -> list[dict[str, Any]]:
    """Each digest class the RBS declares (`OpenSSL::Digest::SHA256`, `Digest::SHA256`) whose
    name is a digest the scanner's OpenSSL rules have a getter for (`EVP_sha256`; there is no
    `EVP_sha2`: `Digest::SHA2` takes its bit length as an argument): its constructor and
    one-shot methods -- its own, or `Digest::Class`'s it inherits -- are that digest."""
    from cbom_binary_scanner._internal.params.js_decode import _c_rules

    rules = []
    declared = {k for r in releases.values() for k in r}
    owners = sorted({o for (o, _) in declared if re.fullmatch(r"(OpenSSL::)?Digest::[A-Z]\w+", o)})
    inherited = {m_ for (o, m_) in declared if o == "Digest::Class"}
    for owner in owners:
        name = owner.rsplit("::", 1)[1]
        getter = [r for r in _c_rules().for_symbol(f"EVP_{name.lower()}") if r.algorithm]
        if not getter:
            continue
        decoded = run_decoder(_SSL, [{"str": name}], None)  # type: ignore[arg-type]
        own = {m_ for (o, m_) in declared if o == owner}
        methods = own | (inherited if owner.startswith("Digest::") else set())
        symbols = [f"{owner}.new"] + [
            f"{owner}.{fn}" for fn in ("digest", "hexdigest", "base64digest")
            if f"self.{fn}" in methods
        ]  # fmt: skip
        rules.append({
            "id": f"ruby.{owner.replace('::', '.')}", "symbols": symbols,
            "algorithm": str(decoded[0]), "operation": "digest",
            "note": f"rbs: class {owner} (its name is the algorithm's)",
        })  # fmt: skip
    return rules


def _tables(root: Path) -> dict[str, Any]:
    padding: dict[str, int] = {}
    for d in sorted(p for p in root.iterdir() if p.name.startswith("openssl-")):
        text = (d / "pkey.rb").read_text(encoding="utf-8")
        # `class RSA` up to the `end` at its own indentation
        rsa = re.search(r"\n([ \t]*)class RSA\b(.*?)\n\1end\n", text, re.S)
        if rsa is None:
            raise ValueError(f"{d.name}: no class RSA in pkey.rb")
        for name, value in re.findall(r"^\s*(\w+_PADDING) = (\d+)$", rsa.group(2), re.M):
            if padding.setdefault(name, int(value)) != int(value):
                raise ValueError(f"{name}: {value} in {d.name}, {padding[name]} elsewhere")
    if not padding:
        raise ValueError("no RSA paddings read")
    return {"_generated_by": "scripts/generate_ruby_param_rules.py (dossier 0034)",
            "rsa_padding": dict(sorted(padding.items()))}  # fmt: skip


def build() -> tuple[str, str]:
    root = base._latest("ruby-api-sources")
    releases: dict[str, dict[tuple[str, str], Method]] = {}
    for d in sorted(p for p in root.iterdir() if p.name.startswith("rbs-")):
        releases[d.name] = {}
        for lib in ("openssl", "digest"):
            releases[d.name].update(read_rbs((d / f"{lib}.rbs").read_text(encoding="utf-8")))
    tables = _tables(root)
    ruby_decode.use_tables(tables)
    rules = [_rule(call, releases) for call in CALLS] + _digest_class_rules(releases)
    text = (
        render(rules)
        .replace("generate_jvm_param_rules_libs.py", "generate_ruby_param_rules.py")
        .replace(
            "from vendor/*-sources (the\n# libraries' own declarations and code; dossier 0033)",
            "from vendor/ruby-api-sources (ruby/rbs\n# signatures and ruby/openssl; dossier 0034)",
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
