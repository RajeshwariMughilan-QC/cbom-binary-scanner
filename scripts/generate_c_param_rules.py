"""Generate the OpenSSL call-site parameter rules and their number tables (dossier 0020).

Inputs (vendored, pinned):
  vendor/openssl-api-headers/<date>/{1.1.1w,3.5.0}/*.h   OpenSSL's public headers
  vendor/qs-knowledge-base/<date>/                       the QuantShield KB (API roles, groups)

Outputs:
  src/cbom_binary_scanner/_internal/params/c_constants_generated.py
  src/cbom_binary_scanner/_internal/params/c_rules_openssl.toml

The knowledge written here is only *which* API carries *which* parameter at which position of
its documented signature (`PARAM_APIS`) and how OpenSSL's names read (`_md_name`,
`_cipher_name`). Every number comes from the headers. What the headers decide, per release:

- a parameter API declared as a function becomes a rule on its own name;
- one defined as a macro becomes a rule on the function the macro expands to, with `when`
  conditions on the expansion's constant arguments (the ctrl code, key type, operation) and the
  parameter at the position the macro's argument lands in -- because a binary only contains the
  expansion (`EVP_PKEY_CTX_set_rsa_keygen_bits` in 1.1.1w is a `RSA_pkey_ctx_ctrl` call).

    python scripts/generate_c_param_rules.py           # write
    python scripts/generate_c_param_rules.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import operator
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
PARAMS = ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params"
CONSTANTS_OUT = PARAMS / "c_constants_generated.py"
RULES_OUT = PARAMS / "c_rules_openssl.toml"
RELEASES = ("1.1.1w", "3.5.0")


# Generated data, loosely typed: a rule as it is written to TOML; a number table.
RuleDict = dict[str, object]
Condition = dict[str, object]
Table = dict[Any, Any]


def _latest(source: str) -> Path:
    dated = sorted(p for p in (VENDOR / source).iterdir() if p.is_dir())
    return dated[-1]


# --------------------------------------------------------------------------- header reading


@dataclass
class Header:
    """One release's headers: object-like defines, function-like macros, function prototypes."""

    release: str
    defines: dict[str, str] = field(default_factory=dict)  # NAME -> expression text
    macros: dict[str, tuple[tuple[str, ...], str]] = field(default_factory=dict)
    functions: dict[str, int] = field(default_factory=dict)  # NAME -> parameter count
    signatures: dict[str, str] = field(default_factory=dict)  # NAME -> parameter list text


_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)(\(([^)]*)\))?(?:\s+(.*))?$")
# A declaration: name, then a parameter list (one level of nested parentheses for function
# pointers), then `;` -- a macro invocation without `;` (DEFINE_STACK_OF(X)) cannot swallow what
# follows it.
_PROTOTYPE = re.compile(r"[\w*)\s]\s*\b(\w+)\s*\(([^;{}#()]*(?:\([^;{}#()]*\)[^;{}#()]*)*)\)\s*;")
# 1.1.1 wraps deprecated declarations without a `;`: DEPRECATEDIN_1_1_0(const SSL_METHOD *f(void))
_DEPRECATED = re.compile(r"\bDEPRECATEDIN_\w+\(((?:[^()]|\([^()]*\))*)\)")
_NOT_FUNCTIONS = frozenset({"if", "while", "for", "return", "sizeof", "switch", "defined"})


def _parameter_count(params: str) -> int:
    params = params.strip()
    if params in ("", "void"):
        return 0
    depth, count = 0, 1
    for char in params:
        depth += char == "("
        depth -= char == ")"
        count += char == "," and depth == 0
    return count


def read_headers(directory: Path, release: str) -> Header:
    header = Header(release)
    for path in sorted(directory.glob("*.h*")):
        text = _COMMENT.sub(" ", path.read_text(encoding="utf-8", errors="replace"))
        text = text.replace("\\\n", " ")
        code: list[str] = []
        for line in text.splitlines():
            m = _DEFINE.match(line)
            if m is None:
                if not line.lstrip().startswith("#"):
                    code.append(line)
                continue
            name, params, body = m.group(1), m.group(3), (m.group(4) or "").strip()
            if m.group(2) is not None and line.split(name, 1)[1].startswith("("):
                args = tuple(a.strip() for a in params.split(",") if a.strip())
                header.macros.setdefault(name, (args, body))
            elif body:
                header.defines.setdefault(name, body)
        unwrapped = _DEPRECATED.sub(r"\1;", "\n".join(code))
        for m in _PROTOTYPE.finditer(unwrapped):
            name = m.group(1)
            if name not in _NOT_FUNCTIONS:
                header.functions.setdefault(name, _parameter_count(m.group(2)))
                header.signatures.setdefault(name, " ".join(m.group(2).split()))
    return header


# ------------------------------------------------------------------- constant expressions

_CAST = re.compile(
    r"\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:long\s+long|long|int|short|char|size_t|"
    r"uint\d+_t|int\d+_t|void\s*\*|char\s*\*)\s*\)"
)
_SUFFIX = re.compile(r"\b(0x[0-9a-fA-F]+|\d+)[uUlL]+\b")
_BINARY: dict[type, Callable[[int, int], int]] = {
    ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
    ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.Add: operator.add,
    ast.Sub: operator.sub, ast.Mult: operator.mul,
}  # fmt: skip


class NotConstant(ValueError):
    pass


def _eval(node: ast.AST) -> int:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return -_eval(node.operand)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
        return ~_eval(node.operand)
    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
        return _BINARY[type(node.op)](_eval(node.left), _eval(node.right))
    raise NotConstant(ast.dump(node))


def evaluate(expression: str, defines: dict[str, str], depth: int = 0) -> int:
    """The integer a C constant expression stands for, through other defines."""
    if depth > 12:
        raise NotConstant(expression)
    text = _SUFFIX.sub(r"\1", _CAST.sub(" ", expression)).strip()

    def substitute(m: re.Match[str]) -> str:
        name = m.group(0)
        if name in defines:
            return f"({evaluate(defines[name], defines, depth + 1)})"
        raise NotConstant(name)

    text = re.sub(r"\b[A-Za-z_]\w*\b", substitute, text)
    try:
        return _eval(ast.parse(text, mode="eval").body)
    except SyntaxError as e:
        raise NotConstant(expression) from e


def constants(header: Header) -> dict[str, int]:
    out = {}
    for name, body in header.defines.items():
        try:
            out[name] = evaluate(body, header.defines)
        except (NotConstant, RecursionError):
            continue
    return out


# ------------------------------------------------------------------------- name tables

_NIST = {
    "prime192v1": "P-192", "secp224r1": "P-224", "prime256v1": "P-256",
    "secp384r1": "P-384", "secp521r1": "P-521",
}  # fmt: skip
_CURVE_SN = re.compile(
    r"^(prime\d+v\d|secp\d+[rk]\d|sect\d+[rk]\d|c2[pt]nb\d+[vw]\d|c2onb\d+[vw]\d|"
    r"brainpoolP\d+[rt]1|wap-wsg-idm-ecid-wtls\d+|Oakley-EC2N-\d|SM2|X25519|X448)$"
)


def nid_tables(header: Header, numbers: dict[str, int]) -> tuple[dict[int, str], dict[int, str]]:
    names: dict[int, str] = {}
    curves: dict[int, str] = {}
    for name, body in header.defines.items():
        if not name.startswith("SN_") or not body.startswith('"'):
            continue
        nid = numbers.get("NID_" + name[3:])
        if nid is None:
            continue
        short = body.strip('"')
        names[nid] = short
        if _CURVE_SN.match(short):
            curves[nid] = _NIST.get(short, short)
    return names, curves


# EVP_PKEY_* type -> the algorithm it is (EVP_PKEY_RSA2 is RSA under another OID).
_PKEY_LABELS = {
    "RSA": "RSA", "RSA2": "RSA", "RSA_PSS": "RSA-PSS", "DSA": "DSA", "DSA1": "DSA",
    "DSA2": "DSA", "DSA3": "DSA", "DSA4": "DSA", "DH": "DH", "DHX": "DH", "EC": "EC",
    "SM2": "SM2", "HMAC": "HMAC", "CMAC": "CMAC", "SCRYPT": "scrypt", "TLS1_PRF": "TLS1-PRF",
    "HKDF": "HKDF", "POLY1305": "Poly1305", "SIPHASH": "SipHash", "X25519": "X25519",
    "ED25519": "Ed25519", "X448": "X448", "ED448": "Ed448",
}  # fmt: skip
# RSA_*_PADDING -> the scheme, in the vocabulary of the Go rules (OAEP, PSS, PKCS1v15).
_PADDING_LABELS = {
    "PKCS1": "PKCS1v15", "NO": "none", "PKCS1_OAEP": "OAEP", "X931": "X9.31",
    "PKCS1_PSS": "PSS", "SSLV23": "SSLv23", "PKCS1_WITH_TLS": "PKCS1v15-TLS",
}  # fmt: skip
_SALTLEN_LABELS = {
    "DIGEST": "digest length", "AUTO": "auto", "MAX": "maximum",
    "AUTO_DIGEST_MAX": "auto, at most the digest length",
}  # fmt: skip
_VERSION_DEFINES = {
    "SSL3_VERSION": "SSL 3.0", "TLS1_VERSION": "TLS 1.0", "TLS1_1_VERSION": "TLS 1.1",
    "TLS1_2_VERSION": "TLS 1.2", "TLS1_3_VERSION": "TLS 1.3", "DTLS1_VERSION": "DTLS 1.0",
    "DTLS1_2_VERSION": "DTLS 1.2", "DTLS1_BAD_VER": "DTLS 1.0 (pre-RFC)",
}  # fmt: skip


def _prefixed(
    numbers: dict[str, int], prefix: str, suffix: str, labels: dict[str, str]
) -> dict[int, str]:
    out: dict[int, str] = {}
    for key, label in labels.items():
        value = numbers.get(f"{prefix}{key}{suffix}")
        if value is not None:
            out[value] = label
    return out


def group_aliases(kb: Path) -> dict[str, str]:
    """Group spelling (lower case) -> one name: the curve for ECDH groups (`prime256v1` ->
    P-256), the algorithm for X25519/X448, else the group's own first-listed spelling."""
    out: dict[str, str] = {}
    first: dict[str, str] = {}
    with open(kb / "common" / "tls_groups.csv", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            group, algorithm, curve = row["group"], row["algorithm"], row["curve"]
            if algorithm == "ECDH" and curve:
                name = curve
            elif algorithm in ("X25519", "X448"):
                name = algorithm
            else:
                name = first.setdefault(algorithm, group)
            out[group.lower()] = name
    return out


def kb_apis(kb: Path, library: str) -> tuple[list[str], list[str]]:
    """(every API the KB lists for the library, the decision points among them)."""
    every: list[str] = []
    decisions: list[str] = []
    with open(
        kb / "C" / "crypto_api_spec" / f"{library}_crypto_api_spec.csv", encoding="utf-8"
    ) as f:
        for row in csv.DictReader(f):
            name = row["function_name"]
            if name and name not in every:
                every.append(name)
                if row["role"] == "decision_point":
                    decisions.append(name)
    return every, decisions


# ------------------------------------------------------------------- parameter API table


@dataclass(frozen=True)
class P:
    arg: int  # 1-based position in the API's documented signature
    field: str
    decode: str = "int"
    unit: str = ""


@dataclass(frozen=True)
class Api:
    name: str
    algorithm: str = ""
    operation: str = ""
    params: tuple[P, ...] = ()
    implies: tuple[tuple[str, str], ...] = ()


def _api(name: str, algorithm: str = "", operation: str = "", *params: P, **implies: str) -> Api:
    return Api(name, algorithm, operation, params, tuple(sorted(implies.items())))


_KEY_BITS = P(2, "key_size", "c_size", "bits")
_MD2 = P(2, "hash_algorithm", "hash_func")

PARAM_APIS: tuple[Api, ...] = (
    # --- key generation and key parameters
    _api("RSA_generate_key_ex", "RSA", "keygen", _KEY_BITS),
    _api("RSA_generate_key", "RSA", "keygen", P(1, "key_size", "c_size", "bits")),
    _api("RSA_generate_multi_prime_key", "RSA", "keygen", _KEY_BITS),
    _api("DSA_generate_parameters_ex", "DSA", "keygen", _KEY_BITS),
    _api("DH_generate_parameters_ex", "DH", "keygen", _KEY_BITS),
    _api("EC_KEY_new_by_curve_name", "EC", "", P(1, "curve", "openssl_nid_curve")),
    _api("EC_KEY_new_by_curve_name_ex", "EC", "", P(3, "curve", "openssl_nid_curve")),
    _api("EC_GROUP_new_by_curve_name", "EC", "", P(1, "curve", "openssl_nid_curve")),
    _api("EC_GROUP_new_by_curve_name_ex", "EC", "", P(3, "curve", "openssl_nid_curve")),
    _api("EVP_PKEY_CTX_set_rsa_keygen_bits", "RSA", "keygen", _KEY_BITS),
    _api("EVP_PKEY_CTX_set_rsa_padding", "RSA", "", P(2, "padding", "openssl_rsa_padding")),
    _api("EVP_PKEY_CTX_set_rsa_oaep_md", "RSA-OAEP", "", _MD2, padding="OAEP"),
    _api("EVP_PKEY_CTX_set_rsa_oaep_md_name", "RSA-OAEP", "",
         P(2, "hash_algorithm", "openssl_name"), padding="OAEP"),
    _api("EVP_PKEY_CTX_set_rsa_mgf1_md", "RSA", "", _MD2),
    _api("EVP_PKEY_CTX_set_rsa_mgf1_md_name", "RSA", "", P(2, "hash_algorithm", "openssl_name")),
    _api("EVP_PKEY_CTX_set_dh_kdf_md", "DH", "key-agreement", _MD2),
    _api("EVP_PKEY_CTX_set_mac_key", "", "mac", P(3, "key_size", "c_size", "bytes")),
    _api("RSA_sign", "RSA", "sign", P(1, "hash_algorithm", "openssl_nid"), padding="PKCS1v15"),
    _api("RSA_verify", "RSA", "verify", P(1, "hash_algorithm", "openssl_nid"),
         padding="PKCS1v15"),
    _api("EVP_PKEY_CTX_set_rsa_pss_saltlen", "RSA-PSS", "",
         P(2, "salt_size", "openssl_pss_saltlen"), padding="PSS"),
    _api("EVP_PKEY_CTX_set_signature_md", "", "sign", _MD2),
    _api("EVP_PKEY_CTX_set_ec_paramgen_curve_nid", "EC", "keygen",
         P(2, "curve", "openssl_nid_curve")),
    _api("EVP_PKEY_CTX_set_group_name", "", "keygen", P(2, "curve", "openssl_curve_name")),
    _api("EVP_PKEY_CTX_set_dsa_paramgen_bits", "DSA", "keygen", _KEY_BITS),
    _api("EVP_PKEY_CTX_set_dsa_paramgen_md", "DSA", "keygen", _MD2),
    _api("EVP_PKEY_CTX_set_dh_paramgen_prime_len", "DH", "keygen", _KEY_BITS),
    _api("EVP_PKEY_CTX_set_ecdh_kdf_md", "ECDH", "key-agreement", _MD2),
    _api("EVP_PKEY_CTX_set_hkdf_md", "HKDF", "derive", _MD2),
    _api("EVP_PKEY_CTX_set_tls1_prf_md", "TLS1-PRF", "derive", _MD2),
    _api("EVP_PKEY_CTX_set_scrypt_N", "scrypt", "derive", P(2, "iterations")),
    _api("EVP_PKEY_CTX_new_id", "", "", P(1, "algorithm", "openssl_pkey_id")),
    _api("EVP_PKEY_CTX_new_from_name", "", "", P(2, "algorithm", "openssl_name")),
    _api("EVP_PKEY_Q_keygen", "", "keygen", P(3, "algorithm", "openssl_name")),
    _api("EVP_RSA_gen", "RSA", "keygen", P(1, "key_size", "c_size", "bits")),
    _api("EVP_EC_gen", "EC", "keygen", P(1, "curve", "openssl_curve_name")),
    _api("EVP_PKEY_new_mac_key", "", "mac",
         P(1, "algorithm", "openssl_pkey_id"), P(4, "key_size", "c_size", "bytes")),
    _api("EVP_PKEY_new_raw_private_key", "", "", P(1, "algorithm", "openssl_pkey_id")),
    _api("EVP_PKEY_new_raw_public_key", "", "", P(1, "algorithm", "openssl_pkey_id")),
    _api("AES_set_encrypt_key", "AES", "encrypt", _KEY_BITS),
    _api("AES_set_decrypt_key", "AES", "decrypt", _KEY_BITS),
    _api("EVP_CIPHER_CTX_set_key_length", "", "", P(2, "key_size", "c_size", "bytes")),
    # --- algorithm chosen by name or by an EVP_CIPHER / EVP_MD object
    _api("EVP_get_cipherbyname", "", "", P(1, "algorithm", "openssl_name")),
    _api("EVP_get_digestbyname", "", "digest", P(1, "algorithm", "openssl_name")),
    _api("EVP_CIPHER_fetch", "", "", P(2, "algorithm", "openssl_name")),
    _api("EVP_MD_fetch", "", "digest", P(2, "algorithm", "openssl_name")),
    _api("EVP_MAC_fetch", "", "mac", P(2, "algorithm", "openssl_name")),
    _api("EVP_KDF_fetch", "", "derive", P(2, "algorithm", "openssl_name")),
    _api("EVP_SIGNATURE_fetch", "", "sign", P(2, "algorithm", "openssl_name")),
    _api("EVP_KEM_fetch", "", "encapsulate", P(2, "algorithm", "openssl_name")),
    _api("EVP_ASYM_CIPHER_fetch", "", "encrypt", P(2, "algorithm", "openssl_name")),
    _api("EVP_KEYEXCH_fetch", "", "key-agreement", P(2, "algorithm", "openssl_name")),
    _api("EVP_KEYMGMT_fetch", "", "keygen", P(2, "algorithm", "openssl_name")),
    _api("EVP_Q_digest", "", "digest", P(2, "algorithm", "openssl_name")),
    _api("EVP_MAC_init", "", "mac", P(3, "key_size", "c_size", "bytes")),
    _api("SSL_CTX_new", "", "config", P(1, "algorithm", "algorithm_func")),
    _api("SSL_CTX_new_ex", "", "config", P(3, "algorithm", "algorithm_func")),
    _api("EVP_EncryptInit", "", "encrypt", P(2, "algorithm", "algorithm_func")),
    _api("EVP_EncryptInit_ex", "", "encrypt", P(2, "algorithm", "algorithm_func")),
    _api("EVP_EncryptInit_ex2", "", "encrypt", P(2, "algorithm", "algorithm_func")),
    _api("EVP_DecryptInit", "", "decrypt", P(2, "algorithm", "algorithm_func")),
    _api("EVP_DecryptInit_ex", "", "decrypt", P(2, "algorithm", "algorithm_func")),
    _api("EVP_DecryptInit_ex2", "", "decrypt", P(2, "algorithm", "algorithm_func")),
    _api("EVP_CipherInit", "", "", P(2, "algorithm", "algorithm_func")),
    _api("EVP_CipherInit_ex", "", "", P(2, "algorithm", "algorithm_func")),
    _api("EVP_CipherInit_ex2", "", "", P(2, "algorithm", "algorithm_func")),
    _api("EVP_DigestInit", "", "digest", P(2, "algorithm", "algorithm_func")),
    _api("EVP_DigestInit_ex", "", "digest", P(2, "algorithm", "algorithm_func")),
    _api("EVP_DigestInit_ex2", "", "digest", P(2, "algorithm", "algorithm_func")),
    _api("EVP_Digest", "", "digest", P(5, "algorithm", "algorithm_func")),
    _api("EVP_DigestSignInit", "", "sign", P(3, "hash_algorithm", "hash_func")),
    _api("EVP_DigestVerifyInit", "", "verify", P(3, "hash_algorithm", "hash_func")),
    _api("EVP_DigestSignInit_ex", "", "sign", P(3, "hash_algorithm", "openssl_name")),
    _api("EVP_DigestVerifyInit_ex", "", "verify", P(3, "hash_algorithm", "openssl_name")),
    # --- MACs and KDFs
    _api("HMAC", "HMAC", "mac", P(1, "hash_algorithm", "hash_func")),
    _api("HMAC_Init", "HMAC", "mac", P(4, "hash_algorithm", "hash_func")),
    _api("HMAC_Init_ex", "HMAC", "mac", P(4, "hash_algorithm", "hash_func")),
    _api("PKCS5_PBKDF2_HMAC", "PBKDF2", "derive", P(4, "salt_size", "c_size", "bytes"),
         P(5, "iterations"), P(6, "hash_algorithm", "hash_func"),
         P(7, "output_size", "c_size", "bytes")),
    _api("PKCS5_PBKDF2_HMAC_SHA1", "PBKDF2", "derive", P(4, "salt_size", "c_size", "bytes"),
         P(5, "iterations"), P(6, "output_size", "c_size", "bytes"), hash_algorithm="SHA-1"),
    _api("EVP_PBE_scrypt", "scrypt", "derive", P(4, "salt_size", "c_size", "bytes"),
         P(5, "iterations"), P(10, "output_size", "c_size", "bytes")),
    # --- TLS
    *(
        _api(f"{scope}_set_{bound}_proto_version", "TLS", "config",
             P(2, "tls_versions", "openssl_tls_version"))
        for scope in ("SSL_CTX", "SSL") for bound in ("min", "max")
    ),
    *(
        _api(f"{scope}_set1_{kind}_list", "TLS", "config",
             P(2, "tls_groups", "openssl_groups_list"))
        for scope in ("SSL_CTX", "SSL") for kind in ("groups", "curves")
    ),
    *(
        _api(f"{scope}_{call}", "TLS", "config", P(2, "cipher_suites", "openssl_cipher_list"))
        for scope in ("SSL_CTX", "SSL") for call in ("set_cipher_list", "set_ciphersuites")
    ),
    *(
        _api(f"{proto}_{side}method".replace("__", "_"), "DTLS" if proto.startswith("D") else "TLS",
             "config", **({"tls_versions": label} if label else {}))
        for proto, label in (
            ("TLS", ""), ("SSLv23", ""), ("TLSv1", "TLS 1.0"), ("TLSv1_1", "TLS 1.1"),
            ("TLSv1_2", "TLS 1.2"), ("SSLv3", "SSL 3.0"), ("DTLS", ""), ("DTLSv1", "DTLS 1.0"),
            ("DTLSv1_2", "DTLS 1.2"),
        )
        for side in ("", "client_", "server_")
    ),
)  # fmt: skip


# --------------------------------------------------------------------- factory functions

_MD_NAMES = {
    "md2": "MD2", "md4": "MD4", "md5": "MD5", "md5_sha1": "MD5+SHA-1", "sha1": "SHA-1",
    "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
    "sha512_224": "SHA-512/224", "sha512_256": "SHA-512/256", "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
    "shake128": "SHAKE128", "shake256": "SHAKE256", "ripemd160": "RIPEMD-160",
    "blake2b512": "BLAKE2b-512", "blake2s256": "BLAKE2s-256", "sm3": "SM3", "mdc2": "MDC2",
    "whirlpool": "WHIRLPOOL",
}  # fmt: skip
_MODES = {
    "cbc": "CBC", "ecb": "ECB", "cfb": "CFB", "cfb1": "CFB", "cfb8": "CFB", "cfb64": "CFB",
    "cfb128": "CFB", "ofb": "OFB", "ctr": "CTR", "gcm": "GCM", "ccm": "CCM", "xts": "XTS",
    "ocb": "OCB", "wrap": "WRAP", "wrap_pad": "WRAP-PAD", "siv": "SIV", "gcm_siv": "GCM-SIV",
}  # fmt: skip
_NOT_CIPHERS = re.compile(r"^EVP_(enc_null|md_null|CIPHER_|MD_|get_|PKEY|.*_CTX)")


def factories(headers: list[Header]) -> list[dict[str, object]]:
    """`const EVP_MD *EVP_sha256(void)` and `const EVP_CIPHER *EVP_aes_256_gcm(void)` from evp.h:
    the call names the algorithm (and a cipher's mode)."""
    names: dict[str, set[str]] = {}
    for h in headers:
        for name, count in h.functions.items():
            if count == 0 and name.startswith("EVP_") and not _NOT_CIPHERS.match(name):
                names.setdefault(name, set()).add(h.release)
    rules = []
    for name in sorted(names):
        tail = name[4:]
        md = _MD_NAMES.get(tail)
        rule: dict[str, object] = {"id": f"openssl.factory.{tail}", "symbols": [name]}
        if md:
            rule |= {"algorithm": md, "operation": "digest"}
        else:
            if not re.match(
                r"^(aes|aria|bf|camellia|cast5|chacha20|des|desx|idea|rc2|rc4|rc5|"
                r"seed|sm4)",
                tail,
            ):
                continue  # not a cipher or digest getter (EVP_aes_... and EVP_sha... only)
            rule["algorithm"] = tail.upper().replace("_", "-")
            mode = next((m for key, m in _MODES.items() if tail.endswith("_" + key)), None)
            if mode:
                rule["implies"] = {"mode": mode}
        rule["note"] = "evp.h getter, OpenSSL " + ", ".join(sorted(names[name]))
        rules.append(rule)
    return rules


# ------------------------------------------------------------------- macros -> rules

_PARAM_IN = re.compile(r"^[\s(]*(?:0\s*\+\s*)?\(?\s*(\w+)\s*\)?[\s)]*$")
# EVP_EC_gen(curve) passes `(char *)(strstr(curve, ""))`: the string itself, type-checked.
_STRSTR = re.compile(r"^[\s(]*strstr\s*\(\s*(\w+)\s*,\s*\"\"\s*\)[\s)]*$")


def _split_args(text: str) -> list[str]:
    depth, current, out = 0, "", []
    for char in text:
        if char == "," and depth == 0:
            out.append(current.strip())
            current = ""
            continue
        depth += char == "("
        depth -= char == ")"
        current += char
    out.append(current.strip())
    return out


def _call_of(body: str) -> tuple[str, list[str]] | None:
    m = re.match(r"^\s*\(?\s*(\w+)\s*\((.*)\)\s*\)?\s*$", body, re.S)
    return (m.group(1), _split_args(m.group(2))) if m else None


def _strip_casts(text: str) -> str:
    return _CAST.sub(" ", text).strip()


def _expansion(
    api: Api, h: Header, numbers: dict[str, int]
) -> tuple[str, dict[int, int], list[Condition]] | None:
    """(callee, {macro param position -> callee position}, conditions) for a macro API, or None
    when the expansion is not one call with the parameters at plain positions."""
    params, body = h.macros[api.name]
    call = _call_of(body)
    if call is None:
        return None
    callee, args = call
    if callee in h.macros and callee not in h.functions:  # a macro over a macro (once)
        inner_params, inner_body = h.macros[callee]
        inner = _call_of(inner_body)
        if inner is None or len(inner_params) != len(args):
            return None
        mapping = dict(zip(inner_params, args, strict=True))
        callee, args = inner[0], [mapping.get(a.strip("() "), a) for a in inner[1]]
    positions: dict[int, int] = {}
    conditions: list[dict[str, object]] = []
    for at, raw in enumerate(args, start=1):
        text = _strip_casts(raw)
        strstr = _STRSTR.match(text)
        if strstr:
            text = strstr.group(1)
        m = _PARAM_IN.match(text)
        if m and m.group(1) in params:
            positions[params.index(m.group(1)) + 1] = at
            continue
        if re.fullmatch(r'\s*"[^"]*"\s*', text):
            conditions.append({"arg": at, "str": text.strip().strip('"')})
            continue
        if text in ("NULL", "") or any(p in re.findall(r"\w+", text) for p in params):
            continue
        try:
            conditions.append({"arg": at, "int": evaluate(text, h.defines)})
        except NotConstant:
            continue
    if not all(p.arg in positions for p in api.params):
        return None
    return callee, positions, conditions


def param_rules(
    headers: list[Header], numbers: dict[str, dict[str, int]]
) -> tuple[list[RuleDict], dict[str, str], list[str]]:
    """(rules, aliases, report). An alias is an API defined as another listed API
    (`SSLv23_method` -> `TLS_method`): a binary calls the other one, which has the rule."""
    rules: dict[str, dict[str, object]] = {}
    aliases: dict[str, str] = {}
    report: list[str] = []
    listed = {a.name for a in PARAM_APIS}
    for api in PARAM_APIS:
        for h in headers:
            if api.name in h.functions:
                count = h.functions[api.name]
                bad = [p.arg for p in api.params if p.arg > count]
                if bad:
                    raise SystemExit(f"{api.name} ({h.release}) has {count} params; reads {bad}")
                key = f"openssl.{api.name}"
                rule = rules.setdefault(key, _rule(key, api, api.name, {}, []))
                rule["note"] = _note(rule, h.release, "function")
            elif api.name in h.macros:
                found = _expansion(api, h, numbers[h.release])
                if found is None:
                    report.append(
                        f"{api.name} ({h.release}): macro not read: {h.macros[api.name][1][:80]}"
                    )
                    continue
                callee, positions, conditions = found
                if callee in listed and not conditions:
                    aliases[api.name] = callee  # SSLv23_method -> TLS_method
                    continue
                if callee == api.name or (not api.params and not conditions):
                    continue
                key = f"openssl.{api.name}.via.{callee}"
                if key in rules and rules[key].get("when", []) != conditions:
                    key = f"{key}.{h.release}"
                rule = rules.setdefault(key, _rule(key, api, callee, positions, conditions))
                rule["note"] = _note(rule, h.release, "macro")
            elif h.defines.get(api.name, "") in listed:
                aliases[api.name] = h.defines[api.name]  # SSL_CTX_set1_curves_list
            else:
                report.append(f"{api.name} ({h.release}): not declared")
    return list(rules.values()), aliases, report


def _rule(
    key: str, api: Api, symbol: str, positions: dict[int, int], conditions: list[Condition]
) -> RuleDict:
    rule: dict[str, object] = {"id": key, "symbols": [symbol]}
    if api.algorithm:
        rule["algorithm"] = api.algorithm
    if api.operation:
        rule["operation"] = api.operation
    if api.implies:
        rule["implies"] = dict(api.implies)
    if conditions:
        rule["when"] = conditions
    rule["param"] = [
        {"arg": positions.get(p.arg, p.arg), "field": p.field, "decode": p.decode}
        | ({"unit": p.unit} if p.unit else {})
        for p in api.params
    ]
    return rule


def _note(rule: dict[str, object], release: str, form: str) -> str:
    prior = str(rule.get("note", ""))
    entry = f"{form} in OpenSSL {release}"
    return entry if not prior else f"{prior}; {entry}"


# ------------------------------------------------------------------------------ output


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {_toml_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(value)


def render_rules(rules: list[dict[str, object]]) -> str:
    lines = [
        "# GENERATED by scripts/generate_c_param_rules.py from vendor/openssl-api-headers and",
        "# vendor/qs-knowledge-base (dossier 0020). Do not edit: override in c_rules.toml.",
        "#",
        "# A rule on a macro's expansion carries `when` conditions on the expansion's constant",
        "# arguments; `arg` counts the called function's own C parameters from 1.",
        "",
    ]
    for rule in rules:
        lines.append("[[rule]]")
        lines.append(f"id = {_toml_value(rule['id'])}")
        lines.append('origin = "openssl-headers"')
        for key in ("algorithm", "operation", "symbols", "implies", "when", "pointer_size", "note"):
            if key in rule:
                lines.append(f"{key} = {_toml_value(rule[key])}")
        for p in rule.get("param", []):  # type: ignore[attr-defined]
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {_toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def _py(value: object) -> str:
    """A Python literal as ruff formats it (double-quoted strings)."""
    return json.dumps(value) if isinstance(value, str) else repr(value)


def _dict(name: str, kind: str, table: Table, comment: str) -> list[str]:
    out = [f"# {comment}", f"{name}: dict[{kind}] = {{"]
    for key in sorted(table):
        k = f"0x{key:04X}" if name in ("TLS_VERSIONS",) else _py(key)
        out.append(f"    {k}: {_py(table[key])},")
    return [*out, "}", ""]


def _frozenset(name: str, names: list[str], comment: str) -> list[str]:
    return [
        f"# {comment}",
        f"{name}: frozenset[str] = frozenset(",
        "    {",
        *(f"        {_py(n)}," for n in sorted(names)),
        "    }",
        ")",
        "",
    ]


def render_constants(
    tables: dict[str, tuple[str, Table, str]], apis: list[str], decisions: list[str]
) -> str:
    lines = [
        '"""OpenSSL numbers for the C parameter decoders -- GENERATED, do not edit by hand.',
        "",
        "From vendor/openssl-api-headers (OpenSSL 1.1.1w and 3.5.0) and vendor/qs-knowledge-base",
        "by `scripts/generate_c_param_rules.py` (dossier 0020). A value is kept only where both",
        'releases agree on it."""',
        "",
        "from __future__ import annotations",
        "",
    ]
    for name, (kind, table, comment) in tables.items():
        lines.extend(_dict(name, kind, table, comment))
    lines += _frozenset(
        "OPENSSL_API",
        apis,
        "Every OpenSSL API the knowledge base lists (any role): the calls the engine records.",
    )
    lines += _frozenset(
        "OPENSSL_DECISIONS",
        decisions,
        "The decision points among them: a call to one that no rule reads is unclassified.",
    )
    return "\n".join(lines)


def _agreed(per_release: list[Table], what: str) -> Table:
    """Entries every release that has them agrees on; a disagreement is dropped, not chosen."""
    out: Table = {}
    dropped = set()
    for table in per_release:
        for key, value in table.items():
            if key in out and out[key] != value:
                dropped.add(key)
            out.setdefault(key, value)
    for key in dropped:
        del out[key]
    if dropped:
        print(
            f"  {what}: {len(dropped)} entries differ between releases, left out", file=sys.stderr
        )
    return out


def build() -> tuple[str, str, list[str]]:
    base = _latest("openssl-api-headers")
    kb = _latest("qs-knowledge-base")
    headers = [read_headers(base / r, r) for r in RELEASES]
    numbers = {h.release: constants(h) for h in headers}
    nids, curves = zip(*(nid_tables(h, numbers[h.release]) for h in headers), strict=True)
    every, decisions = kb_apis(kb, "openssl")
    pkey = [
        {
            numbers[r][f"EVP_PKEY_{k}"]: v
            for k, v in _PKEY_LABELS.items()
            if f"EVP_PKEY_{k}" in numbers[r]
        }
        for r in RELEASES
    ]
    tables = {
        "HEADER_CONSTANTS": ("str, int", _agreed([numbers[r] for r in RELEASES], "constants"),
                             "Every integer #define of the vendored headers (ctrl codes, ids)."),
        "NID_NAMES": ("int, str", _agreed(list(nids), "NIDs"), "NID -> short name (obj_mac.h)."),
        "NID_CURVES": ("int, str", _agreed(list(curves), "curves"),
                       "NIDs that are elliptic curves -> curve name (NIST curves as P-256)."),
        "PKEY_IDS": ("int, str", _agreed(pkey, "pkey ids"), "EVP_PKEY_* -> algorithm."),
        "RSA_PADDINGS": ("int, str", _agreed(
            [_prefixed(numbers[r], "RSA_", "_PADDING", _PADDING_LABELS) for r in RELEASES],
            "paddings"), "RSA_*_PADDING -> padding scheme."),
        "PSS_SALTLEN": ("int, str", _agreed(
            [_prefixed(numbers[r], "RSA_PSS_SALTLEN_", "", _SALTLEN_LABELS) for r in RELEASES],
            "saltlen"), "RSA_PSS_SALTLEN_* special values -> meaning."),
        "TLS_VERSIONS": ("int, str", _agreed(
            [{numbers[r][k]: v for k, v in _VERSION_DEFINES.items() if k in numbers[r]}
             for r in RELEASES], "versions"), "Protocol version numbers."),
        "GROUP_ALIASES": ("str, str", group_aliases(kb),
                          "TLS group spelling (lower case) -> name (KB common/tls_groups.csv)."),
    }  # fmt: skip
    rules, aliases, report = param_rules(headers, numbers)
    tables["API_ALIASES"] = ("str, str", aliases, "An API defined as another listed API.")
    all_rules = factories(headers) + rules
    return render_constants(tables, every, decisions), render_rules(all_rules), report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    args = parser.parse_args(argv)
    constants_text, rules_text, report = build()
    for line in report:
        print("  " + line, file=sys.stderr)
    stale = [
        path
        for path, text in ((CONSTANTS_OUT, constants_text), (RULES_OUT, rules_text))
        if not path.is_file() or path.read_text(encoding="utf-8") != text
    ]
    if args.check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, text in ((CONSTANTS_OUT, constants_text), (RULES_OUT, rules_text)):
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {CONSTANTS_OUT.name}, {RULES_OUT.name} ({rules_text.count('[[rule]]')} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
