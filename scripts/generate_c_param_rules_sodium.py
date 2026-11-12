"""Generate the libsodium and libargon2 call-site parameter rules and tables (dossier 0026).

Inputs (vendored, pinned):
  vendor/libsodium-api-headers/<date>/<release>/   every 1.0.x tag: all public headers in one
                                                   file, the pwhash sources, configure.ac, LICENSE
  vendor/argon2-api-headers/<date>/<tag>/          argon2.h, src/argon2.c, Makefile, LICENSE
  vendor/qs-knowledge-base/<date>/                 the KB's API roles and cost-argument positions

Outputs:
  src/cbom_binary_scanner/_internal/params/c_rules_libsodium.toml
  src/cbom_binary_scanner/_internal/params/c_rules_argon2.toml
  src/cbom_binary_scanner/_internal/params/sodium_tables_generated.json

libsodium names the algorithm in the function, so most rules are *symbol* rules: the export
`crypto_aead_xchacha20poly1305_ietf_encrypt` is XChaCha20-Poly1305 encryption with the key,
nonce and tag sizes its header's macros give. A generic export (`crypto_box_easy`) takes the
algorithm its header's `*_PRIMITIVE` names; the generic multi-part signing API is Ed25519ph
(`crypto_sign_state` is `crypto_sign_ed25519ph_state`, checked). Argument rules read what
varies: password-hash costs, BLAKE2b / KDF / HKDF lengths. Every argument position is checked
against each release's prototype (the parameter's name) and against the KB's cost table.

Releases that ship the same soname (`libtool current - age` in configure.ac) form one family;
the family decides what is computed inside the library: `crypto_pwhash_str`'s Argon2 variant
(read from crypto_pwhash.c) and what the limit functions return (`crypto_pwhash_opslimit_
interactive()`, read from their definitions). scrypt's `pickparams` must be the same at every
tag (checked): `params/sodium_decode.py` follows it.

    python scripts/generate_c_param_rules_sodium.py           # write
    python scripts/generate_c_param_rules_sodium.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import operator
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base

ROOT = base.ROOT
PARAMS = base.PARAMS
SODIUM_OUT = PARAMS / "c_rules_libsodium.toml"
ARGON2_OUT = PARAMS / "c_rules_argon2.toml"
TABLES_OUT = PARAMS / "sodium_tables_generated.json"
ANY = "any"

# --------------------------------------------------------------------------- reading headers


def _version(name: str) -> tuple[int, ...]:
    return tuple(int(x) for x in name.split("."))


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def macros(text: str) -> dict[str, str]:
    """`#define NAME value` (object-like only), continuation lines joined."""
    text = _strip_comments(text).replace("\\\n", " ")
    return {
        m.group(1): m.group(2).strip()
        for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(?![\w(])[ \t]*([^\n]*)", text, re.M)
    }


_BINARY = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Div: operator.floordiv,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
}


def evaluate(name: str, table: dict[str, str], depth: int = 0) -> int | str | None:
    """A macro's value: an integer constant expression or a string; None when it depends on
    anything else (SODIUM_SIZE_MAX, a function-like macro)."""
    raw = table.get(name)
    if raw is None or depth > 20:
        return None
    if m := re.fullmatch(r'"([^"]*)"', raw):
        return m.group(1)
    if re.fullmatch(r"\w+", raw) and raw in table:
        return evaluate(raw, table, depth + 1)
    expression = re.sub(r"\b(0x[0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", raw)
    for token in set(re.findall(r"\b[A-Za-z_]\w*\b", expression)):
        value = evaluate(token, table, depth + 1)
        if not isinstance(value, int):
            return None
        expression = re.sub(rf"\b{token}\b", str(value), expression)
    try:
        return _arith(ast.parse(expression.replace("/", "//"), mode="eval").body)
    except (SyntaxError, ValueError):
        return None


def _arith(node: ast.AST) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
        return int(_BINARY[type(node.op)](_arith(node.left), _arith(node.right)))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return -_arith(node.operand)
    raise ValueError(ast.dump(node))


def prototypes(text: str, marker: str) -> dict[str, list[str]]:
    """Exported function -> its parameter names, from `<marker> <type> name(params);`."""
    text = _strip_comments(text)
    out: dict[str, list[str]] = {}
    pattern = (
        rf"\b{marker}(?:_WEAK)?\s+(?:[\w\*]+\s+)*?\**\s*(\w+)\s*\(([^;{{]*?)\)\s*"
        r"(?:__attribute__\s*\(\(.*?\)\)\s*)*;"
    )
    for m in re.finditer(pattern, text, re.S):
        if not m.group(1).startswith("__"):  # `__declspec(...)` in an MSVC-only block
            out[m.group(1)] = [_param_name(p) for p in _split_params(m.group(2))]
    return out


def _split_params(text: str) -> list[str]:
    depth, part, parts = 0, "", []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += ch
    parts.append(part)
    return [p.strip() for p in parts if p.strip() and p.strip() != "void"]


def _param_name(text: str) -> str:
    text = re.sub(r"\[.*?\]", "", text)
    names = re.findall(r"\w+", text)
    return names[-1] if names else ""


def _returns(text: str) -> dict[str, str]:
    """`T name(void) { return MACRO; }` in a source file -> {name: MACRO}."""
    text = _strip_comments(text)
    found = re.finditer(r"\b(\w+)\s*\(\s*void\s*\)\s*\{\s*return\s+(\w+)\s*;\s*\}", text)
    return {m.group(1): m.group(2) for m in found}


# --------------------------------------------------------------------------- libsodium release


@dataclass
class Release:
    name: str
    soname: str
    macros: dict[str, str]
    exports: dict[str, list[str]]  # function -> parameter names
    limits: dict[str, int] = field(default_factory=dict)  # limit / alg function -> number
    str_variant: str = ""  # crypto_pwhash_str's Argon2 variant
    pickparams: str = ""  # normalised source of scrypt's pickparams
    typedefs: dict[str, str] = field(default_factory=dict)  # typedef name -> the type it names

    def value(self, name: str) -> int | str | None:
        return evaluate(name, self.macros)


def _soname(configure: str) -> str:
    m = re.search(r"^SODIUM_LIBRARY_VERSION=(\d+):(\d+):(\d+)", configure, re.M)
    if m is None:
        raise ValueError("configure.ac: no SODIUM_LIBRARY_VERSION")
    return f"libsodium.so.{int(m.group(1)) - int(m.group(3))}"


def read_release(directory: Path) -> Release:
    headers = (directory / "sodium-headers.h").read_text(encoding="utf-8")
    sources = "\n".join(
        (directory / f).read_text(encoding="utf-8")
        for f in ("pwhash-sources.c", "pwhash-argon2-sources.c", "pwhash-scrypt-sources.c")
    )
    release = Release(
        directory.name,
        _soname((directory / "configure.ac").read_text(encoding="utf-8")),
        macros(headers),
        prototypes(headers, "SODIUM_EXPORT"),
    )
    release.typedefs = {
        n: t for t, n in re.findall(r"typedef\s+(\w+)\s+(\w+)\s*;", _strip_comments(headers))
    }
    for function, macro in _returns(sources).items():
        if function in release.exports and re.search(r"_(opslimit|memlimit|alg)_", function):
            number = release.value(macro)
            if isinstance(number, int):
                release.limits[function] = number
    body = re.search(
        r"\bcrypto_pwhash_str\s*\([^)]*\)\s*\{(.*?)\n\}", _strip_comments(sources), re.S
    )
    if body is not None:
        variant = re.search(r"return\s+crypto_pwhash_(argon2id?)_str\s*\(", body.group(1))
        if variant is None:
            raise ValueError(f"{release.name}: crypto_pwhash_str calls no variant")
        release.str_variant = {"argon2i": "Argon2i", "argon2id": "Argon2id"}[variant.group(1)]
    pick = re.search(r"\bpickparams\s*\(.*?\n\}", _strip_comments(sources), re.S)
    if pick is not None:
        # 1.0.1 added a `(size_t)` cast to `*r * 128` (= 1024): the same value.
        release.pickparams = re.sub(r"\s+", "", pick.group(0)).replace("(size_t)*r", "*r")
    _check_argon2_wrappers(release, sources)
    return release


def _check_argon2_wrappers(release: Release, sources: str) -> None:
    """libsodium's Argon2 is one lane and memlimit / 1024 KiB (dossier 0026 3.3): divided in the
    call from 1.0.15, by `memlimit /= 1024U;` earlier in the same function before."""
    text = _strip_comments(sources)
    calls = list(re.finditer(r"argon2id?_hash_(?:raw|encoded)\s*\(([^;]*?)\)\s*!=", text, re.S))
    for call in calls:
        args = [re.sub(r"\s+", "", a) for a in _split_params(call.group(1))]
        function = text[text.rfind("\n}", 0, call.start()) : call.start()]
        divided = args[1] == "(uint32_t)(memlimit/1024U)" or (
            args[1] == "(uint32_t)memlimit" and re.search(r"memlimit\s*/=\s*1024U", function)
        )
        if args[0] != "(uint32_t)opslimit" or not divided or args[2] != "(uint32_t)1U":
            raise ValueError(f"{release.name}: Argon2 call {args[:3]}: dossier 0026 3.3 changed")
    if "crypto_pwhash_argon2i" in release.exports and not calls:
        raise ValueError(f"{release.name}: no Argon2 call found in the pwhash sources")


def families(releases: list[Release]) -> dict[str, list[Release]]:
    out: dict[str, list[Release]] = {}
    for release in releases:
        out.setdefault(f"libsodium-so{release.soname.rsplit('.', 1)[1]}", []).append(release)
    return out


def _agreed(dicts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    listed = list(dicts)
    if not listed:
        return {}
    keys = set.intersection(*(set(d) for d in listed))
    return {k: listed[0][k] for k in sorted(keys) if all(d[k] == listed[0][k] for d in listed)}


def family_table(members: list[Release]) -> dict[str, Any]:
    """What a set of releases agree on. A limit function a release lacks is no disagreement
    (only calls to existing exports are read)."""
    limits: dict[str, int] = {}
    for function in sorted({f for r in members for f in r.limits}):
        values = {r.limits[function] for r in members if function in r.limits}
        if len(values) == 1:
            limits[function] = values.pop()
    out: dict[str, Any] = {"limits": limits}
    variants = {r.str_variant for r in members if r.str_variant}
    if len(variants) == 1:
        out["str_variant"] = variants.pop()
    return out


# --------------------------------------------------------------------------- libsodium rules

KEY = ("key_size", "bits")
NONCE = ("nonce_size", "bytes")
TAG = ("tag_size", "bytes")
OUT = ("output_size", "bytes")
AEAD = {"KEYBYTES": KEY, "NPUBBYTES": NONCE, "ABYTES": TAG}
SECRETBOX = {"KEYBYTES": KEY, "NONCEBYTES": NONCE, "MACBYTES": TAG}
BOX = {"NONCEBYTES": NONCE, "MACBYTES": TAG}
STREAM = {"KEYBYTES": KEY, "NONCEBYTES": NONCE}
MAC = {"KEYBYTES": KEY, "BYTES": TAG}
HASH = {"BYTES": OUT}
KEYED = {"KEYBYTES": KEY}
SECRETSTREAM = {"KEYBYTES": KEY, "ABYTES": TAG}

# Specific prefix -> (algorithm, fixed implies, size macros, category). A category picks the
# operation of a bare call and of init / update / final.
PRIMITIVES: dict[str, tuple[str, dict[str, str], dict[str, tuple[str, str]], str]] = {
    "crypto_aead_aes256gcm": ("AES-256-GCM", {"mode": "GCM"}, AEAD, "aead"),
    "crypto_aead_aegis128l": ("AEGIS-128L", {}, AEAD, "aead"),
    "crypto_aead_aegis256": ("AEGIS-256", {}, AEAD, "aead"),
    "crypto_aead_chacha20poly1305": ("ChaCha20-Poly1305", {}, AEAD, "aead"),
    "crypto_aead_chacha20poly1305_ietf": ("ChaCha20-Poly1305", {}, AEAD, "aead"),
    "crypto_aead_xchacha20poly1305_ietf": ("XChaCha20-Poly1305", {}, AEAD, "aead"),
    "crypto_secretbox_xsalsa20poly1305": ("XSalsa20-Poly1305", {}, SECRETBOX, "box"),
    "crypto_secretbox_xchacha20poly1305": ("XChaCha20-Poly1305", {}, SECRETBOX, "box"),
    "crypto_secretstream_xchacha20poly1305": ("XChaCha20-Poly1305", {}, SECRETSTREAM, "box"),
    "crypto_box_curve25519xsalsa20poly1305": ("XSalsa20-Poly1305", {"curve": "X25519"}, BOX, "box"),
    "crypto_box_curve25519xchacha20poly1305": (
        "XChaCha20-Poly1305", {"curve": "X25519"}, BOX, "box"),
    "crypto_sign_ed25519": ("Ed25519", {}, {}, "sign"),
    "crypto_sign_ed25519ph": ("Ed25519ph", {}, {}, "sign"),
    "crypto_scalarmult_curve25519": ("X25519", {}, {}, "dh"),
    "crypto_kx": ("X25519", {"hash_algorithm": "BLAKE2b-512"}, {}, "dh"),
    "crypto_stream_xsalsa20": ("XSalsa20", {}, STREAM, "stream"),
    "crypto_stream_xchacha20": ("XChaCha20", {}, STREAM, "stream"),
    "crypto_stream_chacha20": ("ChaCha20", {}, STREAM, "stream"),
    "crypto_stream_chacha20_ietf": ("ChaCha20", {}, STREAM, "stream"),
    "crypto_stream_salsa20": ("Salsa20", {}, STREAM, "stream"),
    "crypto_stream_salsa2012": ("Salsa20/12", {}, STREAM, "stream"),
    "crypto_stream_salsa208": ("Salsa20/8", {}, STREAM, "stream"),
    "crypto_stream_aes128ctr": ("AES-128-CTR", {"mode": "CTR"}, STREAM, "stream"),
    "crypto_auth_hmacsha256": ("HMAC", {"hash_algorithm": "SHA-256"}, MAC, "mac"),
    "crypto_auth_hmacsha512": ("HMAC", {"hash_algorithm": "SHA-512"}, MAC, "mac"),
    "crypto_auth_hmacsha512256": ("HMAC", {"hash_algorithm": "SHA-512"}, MAC, "mac"),
    "crypto_onetimeauth_poly1305": ("Poly1305", {}, MAC, "mac"),
    "crypto_hash_sha256": ("SHA-256", {}, HASH, "hash"),
    "crypto_hash_sha512": ("SHA-512", {}, HASH, "hash"),
    "crypto_hash_sha3256": ("SHA3-256", {}, HASH, "hash"),
    "crypto_hash_sha3512": ("SHA3-512", {}, HASH, "hash"),
    "crypto_xof_shake128": ("SHAKE128", {}, {}, "hash"),
    "crypto_xof_shake256": ("SHAKE256", {}, {}, "hash"),
    "crypto_xof_turboshake128": ("TurboSHAKE128", {}, {}, "hash"),
    "crypto_xof_turboshake256": ("TurboSHAKE256", {}, {}, "hash"),
    "crypto_shorthash_siphash24": ("SipHash-2-4", {}, MAC, "mac"),
    "crypto_shorthash_siphashx24": ("SipHash-2-4", {}, MAC, "mac"),
    "crypto_generichash_blake2b": ("BLAKE2b", {}, {}, "hash"),
    "crypto_kdf_blake2b": ("BLAKE2b", {}, KEYED, "kdf"),
    "crypto_kdf_hkdf_sha256": ("HKDF-SHA-256", {}, {}, "kdf"),
    "crypto_kdf_hkdf_sha512": ("HKDF-SHA-512", {}, {}, "kdf"),
    "crypto_kem_mlkem768": ("ML-KEM-768", {}, {}, "kem"),
    "crypto_kem_xwing": ("X-Wing", {}, {}, "kem"),
    "crypto_pwhash_argon2i": ("Argon2i", {}, {}, "kdf"),
    "crypto_pwhash_argon2id": ("Argon2id", {}, {}, "kdf"),
    "crypto_pwhash_scryptsalsa208sha256": ("scrypt", {}, {}, "kdf"),
    "crypto_ipcrypt": ("ipcrypt-deterministic", {}, KEYED, "stream"),
    "crypto_ipcrypt_nd": ("ipcrypt-nd", {}, KEYED, "stream"),
    "crypto_ipcrypt_ndx": ("ipcrypt-ndx", {}, KEYED, "stream"),
    "crypto_ipcrypt_pfx": ("ipcrypt-pfx", {}, KEYED, "stream"),
}  # fmt: skip

# Generic prefixes: the algorithm is the primitive their `<prefix>_PRIMITIVE` macro names, with
# the generic macros' sizes.
GENERIC = (
    "crypto_secretbox", "crypto_box", "crypto_sign", "crypto_stream", "crypto_auth",
    "crypto_onetimeauth", "crypto_hash", "crypto_shorthash", "crypto_generichash", "crypto_kdf",
    "crypto_kem", "crypto_scalarmult",
)  # fmt: skip
# `crypto_kx_PRIMITIVE` is "x25519blake2b": crypto_kx has no specific variant; kept above.

_ACCESSOR = re.compile(
    r"(bytes|bytes_min|bytes_max|_primitive|primitive|is_available|_tag_\w+|_domain_standard"
    r"|_implementation_name|_set_implementation)$"
)
# Group operations on edwards25519 / ristretto255 and the pre-1.0 batch signature: building
# blocks, not an algorithm a program chooses; they keep no rule (the static scan names them).
_EXCLUDED = ("crypto_scalarmult_ed25519", "crypto_scalarmult_ristretto255",
             "crypto_sign_edwards25519sha512batch")  # fmt: skip
# What may follow a generic prefix for the generic primitive to apply; anything else is another
# primitive under the same prefix (crypto_scalarmult_ed25519) and stops the generator.
_GENERIC_OPS = frozenset({
    "", "easy", "open", "open_easy", "detached", "open_detached", "keypair", "seed_keypair",
    "beforenm", "afternm", "open_afternm", "easy_afternm", "open_easy_afternm",
    "detached_afternm", "open_detached_afternm", "seal", "seal_open", "keygen", "verify",
    "verify_detached", "init", "update", "final", "final_create", "final_verify", "xor", "xor_ic",
    "base", "enc", "dec", "derive_from_key",
})  # fmt: skip
_COST = re.compile(r"_(opslimit|memlimit|alg)_|_(strprefix|passwd_min|passwd_max)$")

_CATEGORY_DEFAULT = {
    "box": "encrypt", "sign": "sign", "dh": "key-agreement", "stream": "encrypt",
    "mac": "mac", "hash": "digest", "kdf": "derive", "aead": "", "kem": "",
}  # fmt: skip


def operation(rest: str, category: str) -> str:
    """The operation of an export from what follows its primitive prefix."""
    if rest in ("", "init", "update", "final", "squeeze", "init_with_domain"):
        return _CATEGORY_DEFAULT[category]
    if rest in ("keypair", "seed_keypair", "keygen", "base"):
        return "keygen"
    if "decrypt" in rest:
        return "decrypt"
    if "encrypt" in rest:
        return "encrypt"
    if category == "sign":
        if rest in ("open",) or "verify" in rest:
            return "verify"
        if rest in ("detached", "final_create"):
            return "sign"
        return ""
    if "verify" in rest:
        return "verify"
    if rest.startswith(("open", "seal_open")) or rest in ("pull", "init_pull"):
        return "decrypt"
    if rest.startswith(("easy", "detached", "seal", "afternm", "xor")) or rest in (
        "push",
        "init_push",
    ):
        return "encrypt"
    if rest.endswith("session_keys") or (rest == "beforenm" and category == "box"):
        return "key-agreement"  # crypto_box_beforenm: the X25519 shared key
    if rest == "beforenm":
        return ""  # AES-GCM / AES-CTR key-schedule precomputation, not an operation
    if rest.startswith("enc"):
        return "encapsulate"
    if rest == "dec":
        return "decapsulate"
    if rest.startswith(("derive", "extract", "expand")):
        return "derive"
    return ""


@dataclass(frozen=True)
class P:
    arg: int
    field: str
    decode: str
    unit: str = ""
    names: tuple[str, ...] = ()  # the prototype's acceptable names for this parameter
    with_arg: int = 0


OUTLEN = ("outlen", "out_len", "hashlen", "subkey_len")
OPS, MEM, ALG = ("opslimit",), ("memlimit",), ("alg",)


def _pwhash(alg_arg: bool) -> tuple[P, ...]:
    params = (
        P(2, "output_size", "c_size", "bytes", OUTLEN),
        P(6, "iterations", "sodium_limit", "", OPS),
        P(7, "memory_cost", "sodium_limit", "bytes", MEM),
    )
    return params + ((P(8, "algorithm", "sodium_pwhash_alg", "", ALG),) if alg_arg else ())


def _str(ops: int, alg: int = 0) -> tuple[P, ...]:
    params = (
        P(ops, "iterations", "sodium_limit", "", OPS),
        P(ops + 1, "memory_cost", "sodium_limit", "bytes", MEM),
    )
    return params + ((P(alg, "algorithm", "sodium_pwhash_alg", "", ALG),) if alg else ())


def _scrypt(ops: int, out: int = 0) -> tuple[P, ...]:
    params = (
        P(ops, "iterations", "sodium_scrypt_n", "", OPS, ops + 1),
        P(ops, "memory_cost", "sodium_scrypt_memory", "bytes", OPS, ops + 1),
        P(ops, "parallelism", "sodium_scrypt_p", "", OPS, ops + 1),
    )
    return params + ((P(out, "output_size", "c_size", "bytes", OUTLEN),) if out else ())


_ARGON2_FIXED = {"parallelism": "1", "parameter_set": "v1.3"}


@dataclass(frozen=True)
class Api:
    params: tuple[P, ...]
    algorithm: str = ""  # "" with no `alg` argument: the family's crypto_pwhash_str variant
    operation: str = "derive"
    implies: tuple[tuple[str, str], ...] = ()
    salt_macro: str = ""  # its salt size
    note: str = ""


_REHASH = "a stored hash's target costs: the program's policy, checked, not used to hash"
PARAM_APIS: dict[str, Api] = {
    "crypto_pwhash": Api(_pwhash(True), implies=tuple(_ARGON2_FIXED.items()),
                         salt_macro="crypto_pwhash_SALTBYTES"),
    "crypto_pwhash_argon2i": Api(_pwhash(False), "Argon2i", implies=tuple(_ARGON2_FIXED.items()),
                                 salt_macro="crypto_pwhash_argon2i_SALTBYTES"),
    "crypto_pwhash_argon2id": Api(_pwhash(False), "Argon2id", implies=tuple(_ARGON2_FIXED.items()),
                                  salt_macro="crypto_pwhash_argon2id_SALTBYTES"),
    "crypto_pwhash_str": Api(_str(4), implies=tuple(_ARGON2_FIXED.items()),
                             salt_macro="crypto_pwhash_SALTBYTES"),
    "crypto_pwhash_str_alg": Api(_str(4, 6), implies=tuple(_ARGON2_FIXED.items()),
                                 salt_macro="crypto_pwhash_SALTBYTES"),
    "crypto_pwhash_argon2i_str": Api(_str(4), "Argon2i", implies=tuple(_ARGON2_FIXED.items()),
                                     salt_macro="crypto_pwhash_argon2i_SALTBYTES"),
    "crypto_pwhash_argon2id_str": Api(_str(4), "Argon2id", implies=tuple(_ARGON2_FIXED.items()),
                                      salt_macro="crypto_pwhash_argon2id_SALTBYTES"),
    "crypto_pwhash_str_needs_rehash": Api(_str(2), "Argon2", "config", note=_REHASH),
    "crypto_pwhash_str_verify": Api((), "Argon2", "verify",
                                    note="the variant and costs are in the stored hash string"),
    "crypto_pwhash_argon2i_str_needs_rehash": Api(_str(2), "Argon2i", "config", note=_REHASH),
    "crypto_pwhash_argon2id_str_needs_rehash": Api(_str(2), "Argon2id", "config", note=_REHASH),
    "crypto_pwhash_scryptsalsa208sha256": Api(
        _scrypt(6, 2), "scrypt", salt_macro="crypto_pwhash_scryptsalsa208sha256_SALTBYTES"),
    "crypto_pwhash_scryptsalsa208sha256_str": Api(
        _scrypt(4), "scrypt", salt_macro="crypto_pwhash_scryptsalsa208sha256_SALTBYTES"),
    "crypto_pwhash_scryptsalsa208sha256_str_needs_rehash": Api(
        _scrypt(2), "scrypt", "config", note=_REHASH),
    "crypto_pwhash_scryptsalsa208sha256_ll": Api((
        P(5, "iterations", "int", "", ("N",)),
        P(5, "memory_cost", "scrypt_memory", "bytes", ("N",), 6),
        P(7, "parallelism", "int", "", ("p",)),
        P(4, "salt_size", "c_size", "bytes", ("saltlen",)),
        P(9, "output_size", "c_size", "bytes", ("buflen",)),
    ), "scrypt"),
}  # fmt: skip

# BLAKE2b (generichash), the KDFs and HMAC's variable key: lengths at the call.
_KEYLEN = ("keylen",)
for _name in ("crypto_generichash", "crypto_generichash_blake2b",
              "crypto_generichash_blake2b_salt_personal"):  # fmt: skip
    PARAM_APIS[_name] = Api(
        (P(2, "output_size", "c_size", "bytes", OUTLEN),
         P(6, "key_size", "c_size", "bytes", _KEYLEN)),
        "BLAKE2b", "digest",
    )  # fmt: skip
for _name in ("crypto_generichash_init", "crypto_generichash_blake2b_init",
              "crypto_generichash_blake2b_init_salt_personal"):  # fmt: skip
    PARAM_APIS[_name] = Api(
        (P(3, "key_size", "c_size", "bytes", _KEYLEN),
         P(4, "output_size", "c_size", "bytes", OUTLEN)),
        "BLAKE2b", "digest",
    )  # fmt: skip
for _name in ("crypto_kdf_derive_from_key", "crypto_kdf_blake2b_derive_from_key"):
    PARAM_APIS[_name] = Api(
        (P(2, "output_size", "c_size", "bytes", OUTLEN),), "BLAKE2b",
        implies=(("key_size", "256"),),
    )  # fmt: skip
_SALT_LEN = P(3, "salt_size", "c_size", "bytes", ("salt_len",))
for _n in (256, 512):
    _hkdf = f"HKDF-SHA-{_n}"
    PARAM_APIS[f"crypto_kdf_hkdf_sha{_n}_expand"] = Api(
        (P(2, "output_size", "c_size", "bytes", OUTLEN),), _hkdf
    )
    PARAM_APIS[f"crypto_kdf_hkdf_sha{_n}_extract"] = Api((_SALT_LEN,), _hkdf)
    PARAM_APIS[f"crypto_kdf_hkdf_sha{_n}_extract_init"] = Api((_SALT_LEN,), _hkdf)
for _n, _hash in ((256, "SHA-256"), (512, "SHA-512"), (512256, "SHA-512")):
    PARAM_APIS[f"crypto_auth_hmacsha{_n}_init"] = Api(
        (P(3, "key_size", "c_size", "bytes", _KEYLEN),), "HMAC", "mac",
        (("hash_algorithm", _hash),),
    )  # fmt: skip


def _check_positions(releases: list[Release], kb_positions: dict[tuple[str, str], int]) -> None:
    """Every argument rule's position names the expected parameter in every release with the
    export, and agrees with the KB's cost table."""
    for name, api in PARAM_APIS.items():
        holders = [r for r in releases if name in r.exports]
        if not holders:
            raise ValueError(f"{name}: in no vendored release")
        for p in api.params:
            for r in holders:
                params = r.exports[name]
                for arg in (p.arg, p.with_arg) if p.with_arg else (p.arg,):
                    if arg > len(params):
                        raise ValueError(f"{r.name} {name}: no argument {arg} ({params})")
                if p.names and params[p.arg - 1] not in p.names:
                    raise ValueError(f"{r.name} {name}: argument {p.arg} is {params[p.arg - 1]!r}")
            kind = {"iterations": "argon2_passes", "memory_cost": "argon2_memory_bytes"}.get(
                p.field
            )
            known = kb_positions.get((name, kind or ""))
            if p.decode == "sodium_limit" and known is not None and known != p.arg:
                raise ValueError(f"{name}: KB puts {kind} at {known}")


def _sizes(
    release: Release, prefix: str, wanted: dict[str, tuple[str, str]]
) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    head, _, last = prefix.rpartition("_")
    for suffix, (field_name, unit) in wanted.items():
        number = release.value(f"{prefix}_{suffix}")
        if number is None:  # 1.0.4 - 1.0.8 spell it crypto_aead_chacha20poly1305_IETF_NPUBBYTES
            number = release.value(f"{head}_{last.upper()}_{suffix}")
        if isinstance(number, int) and number > 0:
            out[field_name] = (str(number * 8 if unit == "bits" else number), unit)
    return out


def classify(release: Release, export: str) -> tuple[str, dict[str, tuple[str, str]], str] | None:
    """(algorithm, implies {field: (value, unit)}, operation) of a name-fixed export."""
    if _ACCESSOR.search(export) or _COST.search(export) or export in PARAM_APIS:
        return None
    if any(export == p or export.startswith(p + "_") for p in _EXCLUDED):
        return None
    specific = [p for p in PRIMITIVES if export == p or export.startswith(p + "_")]
    generic = [g for g in GENERIC if export == g or export.startswith(g + "_")]
    if specific:
        prefix = max(specific, key=len)
        algorithm, fixed, wanted, category = PRIMITIVES[prefix]
        sizes_from = prefix
    elif generic:
        prefix = max(generic, key=len)
        rest = export[len(prefix) :].lstrip("_")
        if rest not in _GENERIC_OPS:
            raise ValueError(f"{release.name}: {export}: not the generic {prefix} (add it)")
        if prefix == "crypto_sign" and rest in ("init", "update", "final_create", "final_verify"):
            if release.typedefs.get("crypto_sign_state") != "crypto_sign_ed25519ph_state":
                raise ValueError(f"{release.name}: crypto_sign_state is not Ed25519ph's")
            primitive = "ed25519ph"
        else:
            named = release.value(f"{prefix}_PRIMITIVE")
            if not isinstance(named, str):
                return None
            primitive = named
        target = f"{prefix}_{primitive}"
        if target not in PRIMITIVES:
            raise ValueError(f"{release.name}: {export}: primitive {primitive!r} not in the table")
        algorithm, fixed, wanted, category = PRIMITIVES[target]
        sizes_from = prefix
    else:
        return None
    rest = export[len(prefix) :].lstrip("_")
    implies = {k: (v, "") for k, v in fixed.items()}
    implies.update(_sizes(release, sizes_from, wanted))
    return algorithm, implies, operation(rest, category)


def build_sodium_rules(
    releases: list[Release], fams: dict[str, list[Release]]
) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    tabled = {f: family_table(m) for f, m in fams.items()}
    # Argument rules.
    for name, api in PARAM_APIS.items():
        holders = [r for r in releases if name in r.exports]
        salt = {r.value(api.salt_macro) for r in holders} if api.salt_macro else set()
        implies = dict(api.implies)
        units: dict[str, str] = {}
        if len(salt) == 1 and isinstance(next(iter(salt)), int):
            implies["salt_size"], units["salt_size"] = str(salt.pop()), "bytes"
        if "key_size" in implies:
            units["key_size"] = "bits"
        decodes_family = any(p.decode.startswith("sodium_") for p in api.params)
        present = sorted({f for f, m in fams.items() if any(name in r.exports for r in m)})
        scopes: list[str] = [ANY]
        if decodes_family or (
            not api.algorithm and not any(p.field == "algorithm" for p in api.params)
        ):
            scopes += present
        for scope in scopes:
            algorithm = api.algorithm
            if not algorithm and not any(p.field == "algorithm" for p in api.params):
                algorithm = tabled[scope]["str_variant"] if scope != ANY else ""
                algorithm = algorithm or (_agreed_variant(tabled, present) if scope == ANY else "")
                algorithm = algorithm or "Argon2"
            rule: dict[str, Any] = {
                "id": f"sodium.{name.removeprefix('crypto_')}"
                + ("" if scope == ANY else f".{scope}"),
                "symbols": [name],
                "operation": api.operation,
            }
            if algorithm:
                rule["algorithm"] = algorithm
            if implies:
                rule["implies"] = implies
            if units:
                rule["implies_units"] = units
            if scope != ANY:
                rule["library_abi"] = [scope]
            note = api.note
            if algorithm == "Argon2" and api.operation != "config":
                note = "the Argon2 variant depends on the libsodium release (soname unknown)"
            if note:
                rule["note"] = note
            rule["param"] = [_param(p, scope) for p in api.params]
            rules.append(rule)
    # Symbol rules.
    groups: dict[tuple[str, str, tuple[tuple[str, str, str], ...]], list[str]] = {}
    for export in sorted({e for r in releases for e in r.exports}):
        holders = [r for r in releases if export in r.exports]
        readings = [classify(r, export) for r in holders]
        if any(x is None for x in readings):
            continue
        algorithms = {x[0] for x in readings if x}
        operations = {x[2] for x in readings if x}
        if len(algorithms) != 1 or len(operations) != 1:
            raise ValueError(f"{export}: releases disagree: {algorithms} {operations}")
        agreed = _agreed([dict(x[1]) for x in readings if x])
        group = (
            algorithms.pop(),
            operations.pop(),
            tuple(sorted((k, v, u) for k, (v, u) in agreed.items())),
        )
        groups.setdefault(group, []).append(export)
    seen: dict[str, int] = {}
    for (algorithm, op, implied), symbols in sorted(groups.items()):
        stem = re.sub(r"[^a-z0-9]+", "_", algorithm.lower()).strip("_")
        key = f"sodium.alg.{stem}.{op or 'object'}".replace("-", "_")
        seen[key] = seen.get(key, 0) + 1
        rule = {"id": key if seen[key] == 1 else f"{key}.{seen[key]}", "symbols": symbols,
                "algorithm": algorithm}  # fmt: skip
        if op:
            rule["operation"] = op
        if implied:
            rule["implies"] = {k: v for k, v, _ in implied}
            units = {k: u for k, _, u in implied if u}
            if units:
                rule["implies_units"] = units
        rules.append(rule)
    return rules


def _agreed_variant(tabled: dict[str, dict[str, Any]], present: list[str]) -> str:
    variants = {tabled[f].get("str_variant", "") for f in present}
    return variants.pop() if len(variants) == 1 else ""


def _param(p: P, scope: str) -> dict[str, Any]:
    out: dict[str, Any] = {"arg": p.arg, "field": p.field}
    out["decode"] = f"{p.decode}:{scope}" if p.decode.startswith("sodium_") else p.decode
    if p.unit:
        out["unit"] = p.unit
    if p.with_arg:
        out["with_arg"] = p.with_arg
    return out


# --------------------------------------------------------------------------- libargon2


@dataclass
class Argon2Tag:
    name: str
    soname: str
    exports: dict[str, list[str]]
    types: dict[int, str]
    versions: dict[int, str]
    context: dict[int, dict[str, list[int]]]  # pointer size -> field -> [offset, size]


_CONTEXT_FIELDS = ("outlen", "saltlen", "t_cost", "m_cost", "lanes", "version")


def read_argon2(directory: Path) -> Argon2Tag:
    header = (directory / "include" / "argon2.h").read_text(encoding="utf-8")
    source = (directory / "src" / "argon2.c").read_text(encoding="utf-8")
    makefile = (directory / "Makefile").read_text(encoding="utf-8")
    m = re.search(r"-soname,libargon2\.so\.(\d+)", makefile) or re.search(
        r"^ABI_VERSION\s*=\s*(\d+)", makefile, re.M
    )
    if m is None:
        raise ValueError(f"argon2 {directory.name}: no soname")
    clean = _strip_comments(header)
    enum = re.search(r"typedef enum Argon2_type\s*\{(.*?)\}", clean, re.S)
    if enum is None:
        raise ValueError(f"argon2 {directory.name}: no argon2_type")
    types = {
        int(v): "Argon2" + n.lower()
        for n, v in re.findall(r"Argon2_(\w+)\s*=\s*(\d+)", enum.group(1))
    }
    versions = {
        int(v, 16): f"v1.{n[1]}"
        for n, v in re.findall(r"ARGON2_VERSION_(\d+)\s*=\s*(0x[0-9a-fA-F]+)", clean)
    }
    number = re.search(r"ARGON2_VERSION_NUMBER\s*=\s*(\w+)", clean)
    if number is None or number.group(1) != "ARGON2_VERSION_13":
        raise ValueError(f"argon2 {directory.name}: ARGON2_VERSION_NUMBER is not 1.3")
    # The one-shot functions pass ARGON2_VERSION_NUMBER (src/argon2.c).
    for call in re.findall(r"return\s+argon2_hash\s*\((.*?)\);", _strip_comments(source), re.S):
        if _split_params(call)[-1] != "ARGON2_VERSION_NUMBER":
            raise ValueError(f"argon2 {directory.name}: a one-shot does not pass version 1.3")
    return Argon2Tag(
        directory.name, f"libargon2.so.{m.group(1)}", prototypes(header, "ARGON2_PUBLIC"),
        types, versions, {8: _layout(clean, 8), 4: _layout(clean, 4)},
    )  # fmt: skip


def _layout(header: str, pointer: int) -> dict[str, list[int]]:
    """argon2_context's field offsets for a pointer size (natural alignment)."""
    body = re.search(r"typedef struct Argon2_Context\s*\{(.*?)\}\s*argon2_context;", header, re.S)
    if body is None:
        raise ValueError("no argon2_context")
    offset, out = 0, {}
    for declaration in body.group(1).split(";"):
        words = declaration.split()
        if not words:
            continue
        is_pointer = "*" in declaration or words[0].endswith("_fptr")
        size = pointer if is_pointer else 4
        if not is_pointer and words[0] != "uint32_t":
            raise ValueError(f"argon2_context: unexpected field {declaration.strip()!r}")
        offset = (offset + size - 1) // size * size
        name = words[-1].lstrip("*")
        if name in _CONTEXT_FIELDS:
            out[name] = [offset, 4]
        offset += size
    return out


_ONESHOT = (
    P(1, "iterations", "int", "", ("t_cost",)),
    P(2, "memory_cost", "kib_bytes", "bytes", ("m_cost",)),
    P(3, "parallelism", "int", "", ("parallelism",)),
    P(7, "salt_size", "c_size", "bytes", ("saltlen",)),
    P(9, "output_size", "c_size", "bytes", ("hashlen",)),
)
_CTX = (
    P(1, "iterations", "argon2_ctx_t_cost"),
    P(1, "memory_cost", "argon2_ctx_memory", "bytes"),
    P(1, "parallelism", "argon2_ctx_lanes"),
    P(1, "parameter_set", "argon2_ctx_version"),
    P(1, "output_size", "argon2_ctx_outlen", "bytes"),
    P(1, "salt_size", "argon2_ctx_saltlen", "bytes"),
)
_VARIANTS = {"d": "Argon2d", "i": "Argon2i", "id": "Argon2id"}


def argon2_apis() -> dict[str, Api]:
    out: dict[str, Api] = {}
    for v, name in _VARIANTS.items():
        # `_encoded` has no hash buffer: hashlen is argument 8 (`_raw`: 9, after `hash`).
        encoded = (*_ONESHOT[:4], P(8, "output_size", "c_size", "bytes", ("hashlen",)))
        for form, params in (("raw", _ONESHOT), ("encoded", encoded)):
            out[f"argon2{v}_hash_{form}"] = Api(params, name, implies=(("parameter_set", "v1.3"),))
        out[f"argon2{v}_ctx"] = Api(_CTX, name)
        out[f"argon2{v}_verify"] = Api((), name, "verify")
        out[f"argon2{v}_verify_ctx"] = Api((), name, "verify")
    out["argon2_hash"] = Api((*_ONESHOT,
        P(12, "algorithm", "argon2_type", "", ("type",)),
        P(13, "parameter_set", "argon2_version", "", ("version",)),
    ))  # fmt: skip
    out["argon2_ctx"] = Api((*_CTX, P(2, "algorithm", "argon2_type", "", ("type",))))
    out["argon2_verify"] = Api((P(4, "algorithm", "argon2_type", "", ("type",)),), "", "verify")
    out["argon2_verify_ctx"] = Api((P(3, "algorithm", "argon2_type", "", ("type",)),), "", "verify")
    return out


def build_argon2_rules(tags: list[Argon2Tag]) -> list[dict[str, Any]]:
    rules = []
    for name, api in argon2_apis().items():
        holders = [t for t in tags if name in t.exports]
        if not holders:
            raise ValueError(f"{name}: in no vendored Argon2 tag")
        for p in api.params:
            for t in holders:
                params = t.exports[name]
                if p.arg > len(params) or (p.names and params[p.arg - 1] not in p.names):
                    raise ValueError(f"argon2 {t.name} {name}: argument {p.arg} of {params}")
        rule: dict[str, Any] = {
            "id": f"argon2.{name}",
            "symbols": [name],
            "operation": api.operation,
        }
        if api.algorithm:
            rule["algorithm"] = api.algorithm
        if api.implies:
            rule["implies"] = dict(api.implies)
        if api.params:
            rule["param"] = [_param(p, ANY) for p in api.params]
        rules.append(rule)
    return rules


# --------------------------------------------------------------------------- output


def render(rules: list[dict[str, Any]], origin: str, header: list[str]) -> str:
    lines = [*header, ""]
    for rule in rules:
        lines.append("[[rule]]")
        lines.append(f"id = {base._toml_value(rule['id'])}")
        lines.append(f'origin = "{origin}"')
        for key in ("algorithm", "operation", "symbols", "implies", "implies_units",
                    "library_abi", "note"):  # fmt: skip
            if key in rule and rule[key] != "":
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for p in rule.get("param", []):
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def _kb_positions(kb: Path) -> dict[tuple[str, str], int]:
    out: dict[tuple[str, str], int] = {}
    with open(kb / "common" / "kdf_cost_arguments.csv", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["argument"].isdigit():
                out[(row["function_name"], row["cost_kind"])] = int(row["argument"])
    return out


def build() -> tuple[str, str, str, list[str]]:
    root = base._latest("libsodium-api-headers")
    kb = base._latest("qs-knowledge-base")
    releases = sorted(
        (read_release(d) for d in root.iterdir() if d.is_dir()), key=lambda r: _version(r.name)
    )
    picks = {r.pickparams for r in releases if r.pickparams}
    if len(picks) != 1:
        raise ValueError(f"scrypt pickparams differs between releases ({len(picks)} versions)")
    _check_positions(releases, _kb_positions(kb))
    fams = families(releases)
    tabled = {ANY: family_table(releases), **{f: family_table(m) for f, m in fams.items()}}
    sodium_rules = build_sodium_rules(releases, fams)
    tags = [
        read_argon2(d) for d in sorted(base._latest("argon2-api-headers").iterdir()) if d.is_dir()
    ]
    for key in ("types", "versions"):
        merged: dict[int, str] = {}
        for t in tags:
            for n, v in getattr(t, key).items():
                if merged.setdefault(n, v) != v:
                    raise ValueError(f"argon2 {key} {n}: {merged[n]} vs {v}")
    layouts = [t.context for t in tags]
    if any(layout != layouts[0] for layout in layouts):
        raise ValueError("argon2_context's layout differs between tags")
    argon2_rules = build_argon2_rules(tags)
    every, decisions = base.kb_apis(kb, "libsodium")
    a_every, a_decisions = base.kb_apis(kb, "libargon2")
    # crypto_pwhash_ALG_* -> variant; the same number at every release that defines it.
    alg_macros = (("crypto_pwhash_ALG_ARGON2I13", "Argon2i"),
                  ("crypto_pwhash_ALG_ARGON2ID13", "Argon2id"))  # fmt: skip
    algs = {str(releases[-1].value(m)): v for m, v in alg_macros}
    for r in releases:
        for m, v in alg_macros:
            if r.value(m) is not None and algs.get(str(r.value(m))) != v:
                raise ValueError(f"{r.name}: {m} = {r.value(m)}")
    document = {
        "generated_by": "scripts/generate_c_param_rules_sodium.py (dossier 0026)",
        "families": {f: [r.name for r in m] for f, m in fams.items()},
        "sonames": {m[0].soname: [f] for f, m in fams.items()},
        "tables": tabled,
        "pwhash_algs": algs,
        "argon2_types": {str(k): v for t in tags for k, v in t.types.items()},
        "argon2_versions": {str(k): v for t in tags for k, v in t.versions.items()},
        "argon2_context": {str(k): v for k, v in layouts[0].items()},
        "argon2_sonames": sorted({t.soname for t in tags}),
        "libsodium_api": sorted(every),
        "libsodium_decisions": sorted(decisions),
        "libargon2_api": sorted(a_every),
        "libargon2_decisions": sorted(a_decisions),
    }
    report = [
        f"{r.name} ({r.soname}): {len(r.exports)} exports, {len(r.limits)} limit functions, "
        f"str -> {r.str_variant or '-'}"
        for r in releases
    ] + [f"argon2 {t.name} ({t.soname}): {len(t.exports)} exports" for t in tags]
    note = "# (dossier 0026). Do not edit: override in c_rules.toml."
    sodium_text = render(sodium_rules, "libsodium-headers", [
        "# GENERATED by scripts/generate_c_param_rules_sodium.py from vendor/libsodium-api-headers",
        note,
        "#",
        "# A decoder `name:family` reads that soname family's table (`any`: what every release",
        "# agrees on). A rule with `library_abi` applies to a binary importing that family's",
        "# soname and takes precedence over the unscoped rule.",
    ])  # fmt: skip
    argon2_text = render(argon2_rules, "argon2-headers", [
        "# GENERATED by scripts/generate_c_param_rules_sodium.py from vendor/argon2-api-headers",
        note,
    ])  # fmt: skip
    tables_text = json.dumps(base_jsonable(document), indent=1, ensure_ascii=False) + "\n"
    return sodium_text, argon2_text, tables_text, report


def base_jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): base_jsonable(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, list | tuple):
        return [base_jsonable(v) for v in value]
    return value


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print what was read per release")
    args = parser.parse_args(argv)
    sodium_text, argon2_text, tables_text, report = build()
    if args.report:
        for line in report:
            print("  " + line, file=sys.stderr)
    outputs = ((SODIUM_OUT, sodium_text), (ARGON2_OUT, argon2_text), (TABLES_OUT, tables_text))
    stale = [p for p, t in outputs if not p.is_file() or p.read_text(encoding="utf-8") != t]
    if args.check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs:
        path.write_text(text, encoding="utf-8", newline="\n")
    print(
        f"wrote {SODIUM_OUT.name} ({sodium_text.count('[[rule]]')} rules), "
        f"{ARGON2_OUT.name} ({argon2_text.count('[[rule]]')} rules), {TABLES_OUT.name}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
