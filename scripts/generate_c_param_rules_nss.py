"""Generate the NSS call-site parameter rules and number tables (dossier 0030).

Inputs (vendored, pinned): vendor/nss-api-headers/<date>/<tag>/ (NSS 3.28, 3.79, 3.98, 3.101,
3.133; MPL-2.0, kept with their notices) and the KB's NSS API roles.
Outputs: params/c_rules_nss.toml, params/nss_tables_generated.json.

NSS names algorithms by number at the call: a PKCS#11 mechanism (`CKM_AES_GCM` = 0x1087), an OID
tag (`SEC_OID_SHA256` = 191), a hash type (`HASH_AlgSHA256` = 4), a TLS suite id. The numbers
are read from the headers of every vendored release and must agree (a name that changed number
stops the generator); NSS's sonames never change, so there are no release families. Each name
is turned into the scanner's vocabulary by parsing its parts (cipher + mode, hash + HMAC, hash +
signature scheme ...); a name the parser does not recognise gets no entry -- unread, never
guessed. Argument positions are checked against every release's prototypes.

    python scripts/generate_c_param_rules_nss.py           # write
    python scripts/generate_c_param_rules_nss.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_c_param_rules_sodium import (
    _param_name,
    _split_params,
    _strip_comments,
    evaluate,
    macros,
)

ROOT = base.ROOT
PARAMS = base.PARAMS
RULES_OUT = PARAMS / "c_rules_nss.toml"
TABLES_OUT = PARAMS / "nss_tables_generated.json"
Entry = dict[str, str]

# --------------------------------------------------------------------------- name parsing

HASHES = {
    "MD2": "MD2", "MD5": "MD5", "SHA_1": "SHA-1", "SHA1": "SHA-1", "SHA224": "SHA-224",
    "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
    "SHA512_224": "SHA-512/224", "SHA512_256": "SHA-512/256", "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
    "RIPEMD160": "RIPEMD-160",
}  # fmt: skip
_HASH = "|".join(sorted(HASHES, key=len, reverse=True))
CIPHERS = {
    "AES": "AES", "DES3": "3DES", "DES2": "3DES", "DES": "DES", "CAMELLIA": "Camellia",
    "ARIA": "ARIA", "SEED": "SEED", "RC2": "RC2", "RC5": "RC5", "IDEA": "IDEA",
    "CAST5": "CAST5", "CAST128": "CAST5", "BLOWFISH": "Blowfish", "TWOFISH": "Twofish",
}  # fmt: skip
_CIPHER = "|".join(sorted(CIPHERS, key=len, reverse=True))
MODES = {
    "ECB": ("ECB", ""), "CBC": ("CBC", ""), "CBC_PAD": ("CBC", "PKCS7"), "GCM": ("GCM", ""),
    "CCM": ("CCM", ""), "CTR": ("CTR", ""), "CTS": ("CTS", ""), "OFB": ("OFB", ""),
    "CFB1": ("CFB1", ""), "CFB8": ("CFB8", ""), "CFB64": ("CFB64", ""), "CFB128": ("CFB128", ""),
    "XTS": ("XTS", ""),
    "KEY_WRAP": ("WRAP", ""), "KEY_WRAP_PAD": ("WRAP", "PKCS7"), "KEY_WRAP_KWP": ("WRAP", ""),
}  # fmt: skip
_MODE = "|".join(sorted(MODES, key=len, reverse=True))
_FIXED_CKM: dict[str, Entry] = {
    "RSA_PKCS_KEY_PAIR_GEN": {"algorithm": "RSA", "keygen": "1"},
    "RSA_PKCS": {"algorithm": "RSA", "padding": "PKCS1v15"},
    "RSA_PKCS_OAEP": {"algorithm": "RSA", "padding": "OAEP"},
    "RSA_PKCS_PSS": {"algorithm": "RSA", "padding": "PSS"},
    "EC_KEY_PAIR_GEN": {"algorithm": "EC", "keygen": "1"},
    "ECDSA_KEY_PAIR_GEN": {"algorithm": "EC", "keygen": "1"},
    "ECDSA": {"algorithm": "ECDSA"},
    "ECDH1_DERIVE": {"algorithm": "ECDH"},
    "ECDH1_COFACTOR_DERIVE": {"algorithm": "ECDH"},
    "DH_PKCS_KEY_PAIR_GEN": {"algorithm": "DH", "keygen": "1"},
    "DH_PKCS_DERIVE": {"algorithm": "DH"},
    "DSA_KEY_PAIR_GEN": {"algorithm": "DSA", "keygen": "1"},
    "DSA": {"algorithm": "DSA"},
    "EC_EDWARDS_KEY_PAIR_GEN": {"algorithm": "EdDSA", "keygen": "1"},
    "EDDSA": {"algorithm": "EdDSA"},
    "RC4": {"algorithm": "RC4"},
    "RC4_KEY_GEN": {"algorithm": "RC4", "keygen": "1"},
    "CHACHA20_POLY1305": {"algorithm": "ChaCha20-Poly1305"},
    "CHACHA20": {"algorithm": "ChaCha20"},
    "CHACHA20_KEY_GEN": {"algorithm": "ChaCha20", "keygen": "1"},
    "PKCS5_PBKD2": {"algorithm": "PBKDF2"},
    "HKDF_DERIVE": {"algorithm": "HKDF"},
    "HKDF_DATA": {"algorithm": "HKDF"},
    "ML_KEM_KEY_PAIR_GEN": {"algorithm": "ML-KEM", "keygen": "1"},
    "ML_KEM": {"algorithm": "ML-KEM"},
    "ML_DSA_KEY_PAIR_GEN": {"algorithm": "ML-DSA", "keygen": "1"},
    "ML_DSA": {"algorithm": "ML-DSA"},
    "KYBER_KEY_PAIR_GEN": {"algorithm": "Kyber", "keygen": "1"},  # CKM_NSS_KYBER*
    "KYBER": {"algorithm": "Kyber"},
    "CHACHA20_CTR": {"algorithm": "ChaCha20"},  # CKM_NSS_CHACHA20_CTR
    "RSA_X_509": {"algorithm": "RSA"},  # raw RSA: no padding scheme
    "X9_42_DH_KEY_PAIR_GEN": {"algorithm": "DH", "keygen": "1"},
    "AES_XTS_KEY_GEN": {"algorithm": "AES", "mode": "XTS", "keygen": "1"},
}


def ckm(name: str) -> Entry | None:
    """`CKM_AES_GCM` -> {algorithm AES, mode GCM}; None for a name not recognised."""
    rest = name.removeprefix("CKM_").removeprefix("NSS_")
    if rest in _FIXED_CKM:
        return dict(_FIXED_CKM[rest])
    if m := re.fullmatch(rf"({_CIPHER})_KEY_GEN", rest):
        return {"algorithm": CIPHERS[m.group(1)], "keygen": "1"}
    if m := re.fullmatch(rf"({_CIPHER})_({_MODE})", rest):
        mode, padding = MODES[m.group(2)]
        out = {"algorithm": CIPHERS[m.group(1)], "mode": mode}
        return out | ({"padding": padding} if padding else {})
    if re.fullmatch(rf"({_CIPHER})_CMAC(?:_GENERAL)?", rest):
        return {"algorithm": "CMAC"}  # as the OpenSSL rules name it
    if m := re.fullmatch(rf"({_HASH})", rest):
        return {"algorithm": HASHES[m.group(1)], "digest": "1"}
    if m := re.fullmatch(rf"({_HASH})_HMAC(?:_GENERAL)?", rest):
        return {"algorithm": "HMAC", "hash_algorithm": HASHES[m.group(1)]}
    if m := re.fullmatch(rf"({_HASH})_RSA_PKCS(_PSS)?", rest):
        return {"algorithm": "RSA", "hash_algorithm": HASHES[m.group(1)],
                "padding": "PSS" if m.group(2) else "PKCS1v15"}  # fmt: skip
    if m := re.fullmatch(rf"(ECDSA|DSA)_({_HASH})", rest):
        return {"algorithm": m.group(1), "hash_algorithm": HASHES[m.group(2)]}
    if m := re.fullmatch(rf"HASH_ML_DSA_({_HASH})", rest):
        return {"algorithm": "HashML-DSA", "hash_algorithm": HASHES[m.group(1)]}
    if m := re.fullmatch(rf"HKDF_({_HASH})", rest):
        return {"algorithm": "HKDF", "hash_algorithm": HASHES[m.group(1)]}
    return None


_OID_CURVES = {
    "ANSIX962_EC_PRIME256V1": "P-256", "SECG_EC_SECP256R1": "P-256",
    "SECG_EC_SECP384R1": "P-384", "SECG_EC_SECP521R1": "P-521", "CURVE25519": "X25519",
    "X25519": "X25519", "ED25519_PUBLIC_KEY": "Ed25519",
}  # fmt: skip


def oid(name: str) -> Entry | None:
    """`SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION` -> {algorithm RSA, hash SHA-256, padding}."""
    rest = name.removeprefix("SEC_OID_")
    if rest in HASHES:
        return {"algorithm": HASHES[rest], "digest": "1"}
    if m := re.fullmatch(rf"PKCS1_({_HASH})_WITH_RSA_ENCRYPTION", rest):
        return {"algorithm": "RSA", "hash_algorithm": HASHES[m.group(1)], "padding": "PKCS1v15"}
    if rest == "PKCS1_RSA_PSS_SIGNATURE":
        return {"algorithm": "RSA", "padding": "PSS"}
    if m := re.fullmatch(rf"ANSIX962_ECDSA_({_HASH})_SIGNATURE", rest):
        return {"algorithm": "ECDSA", "hash_algorithm": HASHES[m.group(1)]}
    if rest == "ANSIX962_ECDSA_SIGNATURE_WITH_SHA1_DIGEST":
        return {"algorithm": "ECDSA", "hash_algorithm": "SHA-1"}
    if rest == "ANSIX9_DSA_SIGNATURE_WITH_SHA1_DIGEST":
        return {"algorithm": "DSA", "hash_algorithm": "SHA-1"}
    if m := re.fullmatch(rf"NIST_DSA_SIGNATURE_WITH_({_HASH})_DIGEST", rest):
        return {"algorithm": "DSA", "hash_algorithm": HASHES[m.group(1)]}
    if rest == "ED25519_SIGNATURE":
        return {"algorithm": "Ed25519"}
    if m := re.fullmatch(rf"HMAC_({_HASH})", rest):
        return {"algorithm": "HMAC", "hash_algorithm": HASHES[m.group(1)]}
    if rest == "PKCS5_PBKDF2":
        return {"algorithm": "PBKDF2"}
    if rest == "PKCS5_PBES2":
        return {"algorithm": "PBES2"}
    if m := re.fullmatch(r"AES_(128|192|256)_(ECB|CBC|GCM|CCM|KEY_WRAP)", rest):
        mode = {"KEY_WRAP": "WRAP"}.get(m.group(2), m.group(2))
        return {"algorithm": f"AES-{m.group(1)}-{mode}"}
    if m := re.fullmatch(r"CAMELLIA_(128|192|256)_CBC", rest):
        return {"algorithm": f"CAMELLIA-{m.group(1)}-CBC"}
    if m := re.fullmatch(r"(ML_DSA|ML_KEM)_(\d+)", rest):
        return {"algorithm": f"{m.group(1).replace('_', '-')}-{m.group(2)}"}
    if rest in _OID_CURVES:
        return {"curve": _OID_CURVES[rest]}
    return _OID_FIXED.get(rest)


_OID_FIXED: dict[str, Entry] = {
    "MD4": {"algorithm": "MD4", "digest": "1"},
    "ED25519": {"algorithm": "Ed25519"},
    "PKCS1_RSA_ENCRYPTION": {"algorithm": "RSA"},
    "PKCS1_RSA_OAEP_ENCRYPTION": {"algorithm": "RSA", "padding": "OAEP"},
    "CHACHA20_POLY1305": {"algorithm": "ChaCha20-Poly1305"},
    "DES_EDE3_CBC": {"algorithm": "DES-EDE3-CBC"},
    "ANSIX962_EC_PRIME192V1": {"curve": "P-192"},
    "SECG_EC_SECP224R1": {"curve": "P-224"},
    "SECG_EC_SECP256K1": {"curve": "secp256k1"},
}


# --------------------------------------------------------------------------- reading headers

_FILES = ("lib/util/pkcs11t.h", "lib/util/pkcs11n.h", "lib/util/secoidt.h", "lib/util/hasht.h",
          "lib/ssl/sslproto.h", "lib/ssl/ssl.h", "lib/ssl/sslt.h")  # fmt: skip
_PROTO_FILES = ("lib/pk11wrap/pk11pub.h", "lib/cryptohi/keyhi.h", "lib/cryptohi/cryptohi.h",
                "lib/cryptohi/sechash.h", "lib/ssl/ssl.h")  # fmt: skip
_VERSIONS = {
    "SSL_LIBRARY_VERSION_2": "SSL 2.0",
    "SSL_LIBRARY_VERSION_3_0": "SSL 3.0",
    "SSL_LIBRARY_VERSION_TLS_1_0": "TLS 1.0",
    "SSL_LIBRARY_VERSION_TLS_1_1": "TLS 1.1",
    "SSL_LIBRARY_VERSION_TLS_1_2": "TLS 1.2",
    "SSL_LIBRARY_VERSION_TLS_1_3": "TLS 1.3",
}


@dataclass
class Release:
    name: str
    numbers: dict[str, dict[str, int]]  # table -> name -> number
    prototypes: dict[str, list[str]]


def _enum(text: str, typedef: str, prefix: str) -> dict[str, int]:
    body = re.search(rf"typedef\s+enum\s*\w*\s*\{{(.*?)\}}\s*{typedef}\s*;", text, re.S)
    if body is None:
        raise ValueError(f"no enum {typedef}")
    out = {}
    for name, value in re.findall(rf"\b({prefix}\w+)\s*=\s*(\w+)", body.group(1)):
        out[name] = int(value, 0)
    return out


def read_release(directory: Path) -> Release:
    texts = {f: (directory / f).read_text(encoding="utf-8", errors="replace") for f in _FILES}
    defined = macros("\n".join(texts.values()))
    numbers: dict[str, dict[str, int]] = {"ckm": {}, "suite": {}, "version": {}, "option": {}}
    for name in defined:
        value = evaluate(name, defined)
        if not isinstance(value, int):
            continue
        if name.startswith("CKM_"):
            numbers["ckm"][name] = value
        elif (
            re.fullmatch(r"(TLS|SSL)_\w+_WITH_\w+|TLS_(AES|CHACHA20)_\w+", name) and value < 0x10000
        ):
            numbers["suite"][name] = value
        elif name in _VERSIONS:
            numbers["version"][name] = value
        elif re.fullmatch(r"SSL_ENABLE_SSL[23]", name):
            numbers["option"][name] = value
    clean = _strip_comments(texts["lib/util/secoidt.h"])
    numbers["oid"] = _enum(clean, "SECOidTag", "SEC_OID_")
    numbers["hash"] = _enum(_strip_comments(texts["lib/util/hasht.h"]), "HASH_HashType", "HASH_Alg")
    declared = "\n".join(
        _strip_comments((directory / f).read_text(encoding="utf-8")) for f in _PROTO_FILES
    )
    protos: dict[str, list[str]] = {}
    for api in {spec["api"] for spec in RULES} | {"SSL_OptionSet", "SSL_OptionSetDefault"}:
        # `<return type> api(params);` -- the declaration, not a call or a macro use
        m = re.search(rf"[\w\*]\s+\**\s*\b{api}\s*\(([^;{{}}]*?)\)\s*;", declared, re.S)
        if m is not None:
            protos[api] = [_param_name(p) for p in _split_params(m.group(1))]
    return Release(directory.name, numbers, protos)


CHANGED: dict[str, list[str]] = {}  # table -> names whose number changed between releases


def _one_number(releases: list[Release], table: str) -> dict[str, int]:
    """Every name with one number in every release that has it. A name whose number changed
    (CKM_TLS12_MAC: 996 in 3.28, 984 from 3.79 -- PKCS#11 3.0's value) is left out, and so is
    every other name at either number: the number alone cannot say which release meant it."""
    seen: dict[str, set[int]] = {}
    for r in releases:
        for name, number in r.numbers[table].items():
            seen.setdefault(name, set()).add(number)
    changed = sorted(n for n, numbers in seen.items() if len(numbers) > 1)
    tainted = {number for n in changed for number in seen[n]}
    CHANGED[table] = changed
    return {n: next(iter(v)) for n, v in seen.items() if len(v) == 1 and not v & tainted}


def _by_number(names: dict[str, int], parse: Any) -> tuple[dict[str, Entry], list[str]]:
    """Number -> entry, from every name that parses; names sharing a number must agree."""
    out: dict[int, Entry] = {}
    unparsed = []
    for name, number in sorted(names.items()):
        entry = parse(name)
        if entry is None:
            unparsed.append(name)
            continue
        if number in out and out[number] != entry:
            # Two parsed names, one number, different meanings: keep only what they share.
            out[number] = {k: v for k, v in out[number].items() if entry.get(k) == v}
        else:
            out[number] = entry
    return {str(n): e for n, e in sorted(out.items()) if e}, unparsed


def _suite_names(names: dict[str, int]) -> dict[str, str]:
    out: dict[int, str] = {}
    for name, number in sorted(names.items(), key=lambda kv: (not kv[0].startswith("TLS_"), kv[0])):
        out.setdefault(number, "TLS_" + name[4:] if name.startswith("SSL_") else name)
    return {str(n): s for n, s in sorted(out.items())}


# --------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class P:
    arg: int
    field: str
    decode: str
    unit: str = ""
    name: str = ""  # the prototype's parameter name at `arg`


def _ckm(arg: int) -> tuple[P, ...]:
    return (P(arg, "algorithm", "nss_ckm_algorithm", name="type"),
            P(arg, "mode", "nss_ckm_mode", name="type"),
            P(arg, "padding", "nss_ckm_padding", name="type"),
            P(arg, "hash_algorithm", "nss_ckm_hash", name="type"))  # fmt: skip


def _oid(arg: int, name: str) -> tuple[P, ...]:
    return (P(arg, "algorithm", "nss_oid_algorithm", name=name),
            P(arg, "hash_algorithm", "nss_oid_hash", name=name),
            P(arg, "padding", "nss_oid_padding", name=name))  # fmt: skip


RULES: list[dict[str, Any]] = [
    {"api": "PK11_KeyGen", "operation": "keygen",
     "params": (*_ckm(2), P(4, "key_size", "c_size", "bytes", "keySize"))},
    {"api": "PK11_TokenKeyGen", "operation": "keygen",
     "params": (*_ckm(2), P(4, "key_size", "c_size", "bytes", "keySize"))},
    {"api": "PK11_ImportSymKey", "params": _ckm(2)},
    {"api": "PK11_CreateContextBySymKey", "params": _ckm(1)},
    {"api": "PK11_CreateDigestContext", "operation": "digest",
     "params": (P(1, "algorithm", "nss_oid_algorithm", name="hashAlg"),)},
    {"api": "PK11_GenerateKeyPair", "operation": "keygen", "params": _ckm(2)},
    # CKM_RSA_PKCS_KEY_PAIR_GEN (0): the params are a PK11RSAGenParams {int keySizeInBits; ...}.
    {"api": "PK11_GenerateKeyPair", "id": "rsa", "operation": "keygen", "algorithm": "RSA",
     "when": [{"arg": 2, "int": 0}],
     "params": (P(3, "key_size", "mem_u32", "bits", "param"),)},
    {"api": "PK11_CreatePBEV2AlgorithmID", "operation": "derive",
     "params": (P(1, "algorithm", "nss_oid_algorithm", name="pbeAlgTag"),
                P(3, "hash_algorithm", "nss_oid_hash", name="prfAlgTag"),
                P(4, "key_size", "c_size", "bytes", "keyLength"),
                P(5, "iterations", "int", name="iteration"))},
    {"api": "HASH_Create", "operation": "digest",
     "params": (P(1, "algorithm", "nss_hash_type", name="type"),)},
    {"api": "SECKEY_CreateRSAPrivateKey", "operation": "keygen", "algorithm": "RSA",
     "params": (P(1, "key_size", "c_size", "bits", "keySizeInBits"),)},
    {"api": "SECKEY_CreateECPrivateKey", "operation": "keygen", "algorithm": "EC", "params": (),
     "note": "the curve is in the DER parameters passed: data"},
    {"api": "SECKEY_CreateDHPrivateKey", "operation": "keygen", "algorithm": "DH", "params": (),
     "note": "the group is in the parameters passed: data"},
    {"api": "SGN_NewContext", "operation": "sign", "params": _oid(1, "alg")},
    {"api": "VFY_CreateContext", "operation": "verify", "params": _oid(3, "sigAlg")},
    {"api": "SSL_ImportFD", "operation": "config", "algorithm": "TLS", "params": (),
     "note": "a TLS socket; its settings are read at the SSL_* calls that set them"},
    {"api": "SSL_VersionRangeSet", "operation": "config", "algorithm": "TLS",
     "params": (P(2, "tls_versions", "nss_version_range", name="vrange"),)},
    {"api": "SSL_VersionRangeSetDefault", "operation": "config", "algorithm": "TLS",
     "params": (P(2, "tls_versions", "nss_version_range", name="vrange"),)},
    {"api": "SSL_CipherPrefSet", "operation": "config", "algorithm": "TLS", "params": ()},
    {"api": "SSL_CipherPrefSet", "id": "enabled", "operation": "config", "algorithm": "TLS",
     "when": [{"arg": 3, "int": 1}],
     "params": (P(2, "cipher_suites", "nss_suite", name="cipher"),)},
    {"api": "SSL_CipherPrefSetDefault", "operation": "config", "algorithm": "TLS", "params": ()},
    {"api": "SSL_CipherPrefSetDefault", "id": "enabled", "operation": "config", "algorithm": "TLS",
     "when": [{"arg": 2, "int": 1}],
     "params": (P(1, "cipher_suites", "nss_suite", name="cipher"),)},
    {"api": "SSL_OptionSet", "operation": "config", "algorithm": "TLS", "params": ()},
    {"api": "SSL_OptionSetDefault", "operation": "config", "algorithm": "TLS", "params": ()},
]  # fmt: skip


def _option_rules(options: dict[str, int]) -> list[dict[str, Any]]:
    """SSL_OptionSet(fd, SSL_ENABLE_SSL3, PR_TRUE) enables SSL 3.0 (option arg 2, value arg 3)."""
    out = []
    for api, opt, val in (("SSL_OptionSet", 2, 3), ("SSL_OptionSetDefault", 1, 2)):
        for name, number in sorted(options.items()):
            version = {"SSL_ENABLE_SSL2": "SSL 2.0", "SSL_ENABLE_SSL3": "SSL 3.0"}[name]
            out.append({"api": api, "id": name.lower(), "operation": "config", "algorithm": "TLS",
                        "when": [{"arg": opt, "int": number}, {"arg": val, "int": 1}],
                        "implies": {"tls_versions": version}, "params": ()})  # fmt: skip
    return out


def build_rules(releases: list[Release], options: dict[str, int]) -> list[dict[str, Any]]:
    rules = []
    for spec in [*RULES, *_option_rules(options)]:
        api = spec["api"]
        holders = [r for r in releases if api in r.prototypes]
        if not holders:
            raise ValueError(f"{api}: no prototype in any vendored release")
        for p in spec["params"]:
            for r in holders:
                declared = r.prototypes[api]
                if p.arg > len(declared) or (p.name and declared[p.arg - 1] != p.name):
                    raise ValueError(f"{r.name} {api}: argument {p.arg} of {declared}")
        rule: dict[str, Any] = {"id": f"nss.{api}" + (f".{spec['id']}" if "id" in spec else ""),
                                "symbols": [api]}  # fmt: skip
        for key in ("algorithm", "operation", "implies", "note", "when"):
            if key in spec:
                rule[key] = spec[key]
        params: list[dict[str, Any]] = [
            {"arg": p.arg, "field": p.field, "decode": p.decode}
            | ({"unit": p.unit} if p.unit else {})
            for p in spec["params"]
        ]
        if params:
            rule["param"] = params
        rules.append(rule)
    return rules


def render(rules: list[dict[str, Any]]) -> str:
    lines = [
        "# GENERATED by scripts/generate_c_param_rules_nss.py from vendor/nss-api-headers",
        "# (dossier 0030). Do not edit: override in c_rules.toml.",
        "",
    ]
    for rule in rules:
        lines += ["[[rule]]", f"id = {base._toml_value(rule['id'])}", 'origin = "nss-headers"']
        for key in ("algorithm", "operation", "symbols", "implies", "note"):
            if key in rule:
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for c in rule.get("when", []):
            lines += ["[[rule.when]]"] + [f"{k} = {base._toml_value(v)}" for k, v in c.items()]
        for p in rule.get("param", []):
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


NO_PARAMETER: dict[str, str] = {}  # every KB decision point has a rule (asserted in build)


def build() -> tuple[str, str, list[str]]:
    root = base._latest("nss-api-headers")
    kb = base._latest("qs-knowledge-base")
    releases = [read_release(d) for d in sorted(root.iterdir()) if d.name.startswith("NSS_")]
    releases.sort(key=lambda r: [int(x) for x in re.findall(r"\d+", r.name)])
    ckms, ckm_unparsed = _by_number(_one_number(releases, "ckm"), ckm)
    oids, oid_unparsed = _by_number(_one_number(releases, "oid"), oid)
    hashes = {str(n): HASHES[name.removeprefix("HASH_Alg")]
              for name, n in _one_number(releases, "hash").items()
              if name.removeprefix("HASH_Alg") in HASHES}  # fmt: skip
    suites = _suite_names(_one_number(releases, "suite"))
    versions = {str(n): _VERSIONS[name] for name, n in _one_number(releases, "version").items()}
    options = _one_number(releases, "option")
    rules = build_rules(releases, options)
    every, decisions = base.kb_apis(kb, "nss")
    ruled = {s for r in rules for s in r["symbols"]}
    missing = [d for d in decisions if d not in ruled]
    if missing:
        raise ValueError(f"KB decision points without a rule: {missing}")
    document = {
        "generated_by": "scripts/generate_c_param_rules_nss.py (dossier 0030)",
        "releases": [r.name for r in releases],
        "ckm": ckms, "oid": oids, "hash_type": hashes, "suite": suites, "version": versions,
        "nss_api": sorted(every), "nss_decisions": sorted(decisions),
    }  # fmt: skip
    report = [
        f"mechanisms: {len(ckms)} numbers mapped, {len(ckm_unparsed)} names not recognised",
        f"OID tags: {len(oids)} mapped, {len(oid_unparsed)} not recognised (non-crypto OIDs)",
        f"hash types {len(hashes)}, suites {len(suites)}, versions {len(versions)}, "
        f"options {sorted(options)}",
        f"names whose number changed (left out): {CHANGED}",
    ]
    text = json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    return render(rules), text, report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print what was read")
    args = parser.parse_args(argv)
    rules_text, tables_text, report = build()
    if args.report:
        for line in report:
            print("  " + line, file=sys.stderr)
    outputs = ((RULES_OUT, rules_text), (TABLES_OUT, tables_text))
    stale = [p for p, t in outputs if not p.is_file() or p.read_text(encoding="utf-8") != t]
    if args.check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs:
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {RULES_OUT.name} ({rules_text.count('[[rule]]')} rules), {TABLES_OUT.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
