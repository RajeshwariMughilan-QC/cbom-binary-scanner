"""Generate the mbedTLS / PSA Crypto call-site parameter rules and their tables (dossier 0022).

Inputs (vendored, pinned):
  vendor/mbedtls-api-headers/<date>/<release>/      mbedTLS (and TF-PSA-Crypto) public headers,
                                                    the CMake file naming the sonames, LICENSE
  vendor/qs-knowledge-base/<date>/                  the QuantShield KB (API roles, group names)
  vendor/iana-tls-parameters/<date>/                TLS supported-groups registry

Outputs:
  src/cbom_binary_scanner/_internal/params/c_rules_mbedtls.toml
  src/cbom_binary_scanner/_internal/params/mbedtls_tables_generated.json

mbedTLS renumbers its enums between release lines (`MBEDTLS_MD_SHA1` is 4 in 2.28, 5 in 3.6)
and changes signatures (`mbedtls_rsa_init` loses two parameters in 3.0). Each line has its own
shared-library sonames, so a binary's imports say which line it was built against. Releases
with the same sonames form one *family*; every number table is kept per family (values its
releases agree on) and once more as `any` (values every vendored release agrees on), for a
binary whose sonames are unknown or absent (a static link, an unversioned DLL).

A rule's arguments are found by their *parameter name* in each release's prototype, so a
parameter that moves (`md_alg`: 5th in 2.x `mbedtls_rsa_pkcs1_sign`, 4th in 3.x) is read where
the header puts it. For each API one unscoped rule reads what all releases agree on, with the
`any` tables; a family whose positions or tables differ gets its own rule, scoped by
`library_abi`, which takes precedence where the binary's family is known.

The knowledge written here is only which API carries which parameter under which name
(`APIS`) and how mbedTLS's and PSA's names read (the `*_LABELS` tables). Every number comes from
the headers.

    python scripts/generate_c_param_rules_mbedtls.py           # write
    python scripts/generate_c_param_rules_mbedtls.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import csv
import json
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
RULES_OUT = PARAMS / "c_rules_mbedtls.toml"
TABLES_OUT = PARAMS / "mbedtls_tables_generated.json"
ANY = "any"

Table = dict[Any, Any]


# --------------------------------------------------------------------------- releases


@dataclass
class Release:
    name: str  # "3.6.2"
    header: base.Header
    numbers: dict[str, int]
    enums: dict[str, dict[str, int]]  # enum type -> member -> value
    inline: dict[str, str]  # static inline function -> its parameter list
    structs: dict[str, str]  # struct / typedef name -> body text
    config: frozenset[str]  # MBEDTLS_* / PSA_WANT_* the default configuration defines
    sonames: tuple[str, ...]
    text: str = field(repr=False, default="")

    @property
    def line(self) -> str:
        return ".".join(self.name.split(".")[:2])

    def params(self, function: str) -> str | None:
        """The parameter list of a declared or `static inline` function, else None."""
        if function in self.header.signatures:
            return self.header.signatures[function]
        return self.inline.get(function)


_TYPE_CAST = re.compile(r"\(\s*(?:const\s+)?(?:psa|mbedtls)_\w+_t\s*\)")
_INLINE = re.compile(r"\bstatic\s+(?:inline|__inline)\s+[\w\s*]*?\b(\w+)\s*\(([^()]*)\)\s*\{")
_ENUM = re.compile(r"\benum\s*(\w*)\s*\{([^{}]*)\}\s*(\w*)\s*;")
_CONFIG_DEFINE = re.compile(r"^\s*#\s*define\s+((?:MBEDTLS|PSA_WANT)_\w+)\s*$", re.M)


def _read_dirs(directory: Path) -> list[Path]:
    subdirs = ("mbedtls", "psa", "tf-psa-crypto/mbedtls", "tf-psa-crypto/psa")
    return [directory / s for s in subdirs if (directory / s).is_dir()]


def _merge(headers: list[base.Header], release: str) -> base.Header:
    merged = base.Header(release)
    for h in headers:
        for name in ("defines", "macros", "functions", "signatures"):
            target = getattr(merged, name)
            for key, value in getattr(h, name).items():
                target.setdefault(key, value)
    return merged


def _strip_type_casts(header: base.Header) -> None:
    header.defines = {k: _TYPE_CAST.sub(" ", v) for k, v in header.defines.items()}
    header.macros = {k: (p, _TYPE_CAST.sub(" ", b)) for k, (p, b) in header.macros.items()}


def _code_text(paths: Iterable[Path]) -> str:
    out = []
    for path in paths:
        text = base._COMMENT.sub(" ", path.read_text(encoding="utf-8", errors="replace"))
        text = re.sub(r"//[^\n]*", " ", text).replace("\\\n", " ")
        out.append(text)
    return "\n".join(out)


def _sonames(directory: Path) -> tuple[str, ...]:
    out = []
    text = (directory / "CMakeLists.txt").read_text(encoding="utf-8")
    # 2.16: set_target_properties(mbedcrypto ...); later: ${mbedcrypto_target}
    for lib, n in re.findall(
        r"set_target_properties\(\s*(?:\$\{)?(mbedcrypto|mbedx509|mbedtls)"
        r"(?:_target\})?\s+PROPERTIES\s+VERSION\s+\S+\s+SOVERSION\s+(\d+)",
        text,
    ):
        out.append(f"lib{lib}.so.{n}")
    for lib, n in re.findall(r"set\(MBEDTLS_(CRYPTO|X509|TLS)_SOVERSION\s+(\d+)\)", text):
        out.append(f"libmbed{lib.lower()}.so.{n}")
    tf = directory / "tf-psa-crypto" / "CMakeLists.txt"
    if tf.is_file():
        for n in re.findall(r"set\(TF_PSA_CRYPTO_SOVERSION\s+(\d+)\)", tf.read_text("utf-8")):
            out.append(f"libtfpsacrypto.so.{n}")
    if not out:
        raise SystemExit(f"{directory}: no SOVERSION found")
    return tuple(sorted(out))


def read_release(directory: Path) -> Release:
    name = directory.name
    paths = sorted(p for d in _read_dirs(directory) for p in d.glob("*.h"))
    header = _merge([base.read_headers(d, name) for d in _read_dirs(directory)], name)
    _strip_type_casts(header)
    numbers = base.constants(header)
    text = _code_text(paths)
    config_files = [
        p for p in paths if p.name in ("config.h", "mbedtls_config.h", "crypto_config.h")
    ]
    config = frozenset(m for p in config_files for m in _CONFIG_DEFINE.findall(_code_text([p])))
    enums = _enums(text, header, numbers)
    for members in enums.values():
        for member, value in members.items():
            numbers.setdefault(member, value)
    inline = {m.group(1): " ".join(m.group(2).split()) for m in _INLINE.finditer(text)}
    return Release(
        name, header, numbers, enums, inline, _structs(text), config, _sonames(directory), text
    )


_READ_ENUMS = frozenset(
    {
        "mbedtls_md_type_t",
        "mbedtls_cipher_type_t",
        "mbedtls_cipher_id_t",
        "mbedtls_cipher_mode_t",
        "mbedtls_cipher_padding_t",
        "mbedtls_ecp_group_id",
        "mbedtls_pk_type_t",
        "mbedtls_ssl_protocol_version",
        "mbedtls_sha3_id",
    }
)
_READ_ENUM_PREFIXES = ("mbedtls_lms_", "mbedtls_lmots_")


def _enums(text: str, header: base.Header, numbers: dict[str, int]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for m in _ENUM.finditer(text):
        type_name = m.group(3) or m.group(1)
        if not type_name:
            continue
        env = {**header.defines, **{k: str(v) for k, v in numbers.items()}}
        members: dict[str, int] = {}
        value = -1
        for part in m.group(2).split(","):
            part = part.strip()
            if not part:
                continue
            if part.startswith("#"):
                # A member under #if would shift the implicit numbers after it: an enum the
                # tables read must not have one; any other is left out.
                if type_name in _READ_ENUMS or type_name.startswith(_READ_ENUM_PREFIXES):
                    raise SystemExit(f"{header.release}: preprocessor line in enum {type_name}")
                members = {}
                break
            key, _, expression = part.partition("=")
            key = key.strip()
            value = base.evaluate(expression, env) if expression.strip() else value + 1
            members[key] = value
            env[key] = str(value)
        out.setdefault(type_name, members)
    return out


# ------------------------------------------------------------------- expressions with macros


def _call_arguments(text: str, start: int) -> tuple[list[str], int]:
    """The comma-separated arguments of the call whose `(` is at `start`; and the end index."""
    depth, at = 0, start
    while at < len(text):
        depth += text[at] == "("
        depth -= text[at] == ")"
        if depth == 0:
            return base._split_args(text[start + 1 : at]), at + 1
        at += 1
    raise base.NotConstant(text)


def expand(text: str, release: Release, depth: int = 0) -> str:
    """Function-like macros replaced by their bodies, recursively (object-like defines are left
    for `base.evaluate`)."""
    if depth > 12:
        raise base.NotConstant(text)
    macros = release.header.macros
    out, at = "", 0
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", text):
        if m.start() < at or m.group(1) not in macros:
            continue
        params, body = macros[m.group(1)]
        args, end = _call_arguments(text, m.end() - 1)
        if len(args) != len(params):
            raise base.NotConstant(text)
        for p, a in zip(params, args, strict=True):
            body = re.sub(rf"\b{re.escape(p)}\b", f"({a})", body)
        out += text[at : m.start()] + "(" + expand(body, release, depth + 1) + ")"
        at = end
    return out + text[at:]


def value_of(expression: str, release: Release) -> int:
    env = {**release.header.defines, **{k: str(v) for k, v in release.numbers.items()}}
    return base.evaluate(expand(expression, release), env)


# --------------------------------------------------------------------------- struct layouts


def _structs(text: str) -> dict[str, str]:
    """`struct NAME { ... };` and `typedef struct [TAG] { ... } NAME;` bodies, by both names."""
    out: dict[str, str] = {}
    for m in re.finditer(r"\b(typedef\s+)?struct\s+(\w*)\s*\{", text):
        depth, at = 0, m.end() - 1
        while at < len(text):
            depth += text[at] == "{"
            depth -= text[at] == "}"
            if depth == 0:
                break
            at += 1
        body = text[m.end() : at]
        if m.group(2):
            out.setdefault(m.group(2), body)
        if m.group(1):
            alias = re.match(r"\s*(\w+)\s*;", text[at + 1 :])
            if alias:
                out.setdefault(alias.group(1), body)
    # typedef struct psa_key_policy_s psa_key_policy_t;
    for tag, alias in re.findall(r"\btypedef\s+struct\s+(\w+)\s+(\w+)\s*;", text):
        if tag in out:
            out.setdefault(alias, out[tag])
    return out


_SIZES = {
    "uint8_t": 1,
    "int8_t": 1,
    "char": 1,
    "unsigned char": 1,
    "uint16_t": 2,
    "int16_t": 2,
    "uint32_t": 4,
    "int32_t": 4,
    "int": 4,
    "unsigned": 4,
    "unsigned int": 4,
    "uint64_t": 8,
    "psa_key_type_t": 2,
    "psa_key_bits_t": 2,
    "psa_key_attributes_flag_t": 2,
    "psa_key_lifetime_t": 4,
    "psa_key_id_t": 4,
    "psa_key_usage_t": 4,
    "psa_algorithm_t": 4,
    "psa_key_slot_number_t": 8,
    "mbedtls_ssl_protocol_version": 4,
    "mbedtls_key_owner_id_t": 4,
}
_POINTER_TYPES = ("size_t", "uintptr_t", "intptr_t")


def _active_lines(body: str, config: frozenset[str]) -> list[str]:
    """The lines of a struct body under the default configuration: `#if defined(X)` blocks
    (with `!`, `&&`, `||`), `#ifdef`, `#ifndef`, `#else`, `#endif`."""
    stack: list[bool] = []
    out = []
    for line in body.splitlines():
        s = line.strip()
        if s.startswith("#"):
            directive = s[1:].strip()
            if directive.startswith(("ifdef", "ifndef")):
                word, name = directive.split()[:2]
                stack.append((name in config) == (word == "ifdef"))
            elif directive.startswith("if "):
                condition = re.sub(
                    r"defined\s*\(\s*(\w+)\s*\)", lambda m: str(m.group(1) in config), directive[3:]
                )
                condition = condition.replace("!", " not ").replace("&&", " and ")
                condition = condition.replace("||", " or ")
                if not re.fullmatch(r"[\sA-Za-z()]*", condition) or re.search(
                    r"\b(?!True\b|False\b|not\b|and\b|or\b)\w+", condition
                ):
                    raise SystemExit(f"struct condition not understood: {s}")
                stack.append(bool(eval(condition)))  # noqa: S307 - True/False/not/and/or only
            elif directive.startswith("else"):
                stack[-1] = not stack[-1]
            elif directive.startswith("endif"):
                stack.pop()
            continue
        if all(stack):
            out.append(line)
    return out


def layout(release: Release, struct: str, pointer: int) -> list[tuple[str, int, int]]:
    """Flattened (path, offset, size) of a struct's fields, natural alignment; fields after the
    first one of unknown size are left out (the caller asks only for leading fields)."""
    fields, _ = _layout(release, struct, pointer, 0)
    return fields


def _layout(
    release: Release, struct: str, pointer: int, depth: int
) -> tuple[list[tuple[str, int, int]], int]:
    if depth > 4 or struct not in release.structs:
        raise KeyError(struct)
    body = re.sub(r"MBEDTLS_PRIVATE\s*\(\s*(\w+)\s*\)", r"\1", release.structs[struct])
    out: list[tuple[str, int, int]] = []
    offset, alignment = 0, 1
    for statement in " ".join(_active_lines(body, release.config)).split(";"):
        statement = statement.strip()
        if not statement:
            continue
        m = re.fullmatch(r"(?:const\s+)?([\w\s]+?)\s*(\*?)\s*(\w+)\s*(\[\s*\w+\s*\])?", statement)
        if m is None or m.group(4):
            break  # an array, bitfield or anything unusual: stop, the leading fields are known
        type_name, star, name = " ".join(m.group(1).split()), m.group(2), m.group(3)
        if star or type_name in _POINTER_TYPES:
            inner: list[tuple[str, int, int]] = []
            size, align = pointer, pointer
        elif type_name == "mbedtls_svc_key_id_t":
            owner = "MBEDTLS_PSA_CRYPTO_KEY_ID_ENCODES_OWNER" in release.config
            size = align = 4
            if owner:
                size = 8
            inner = []
        elif type_name in _SIZES:
            size = align = _SIZES[type_name]
            inner = []
        else:
            try:
                inner, size = _layout(release, type_name, pointer, depth + 1)
            except KeyError:
                break
            align = max((s for _, _, s in inner), default=1)
        offset = (offset + align - 1) // align * align
        out.append((name, offset, size))
        out.extend((f"{name}.{p}", offset + o, s) for p, o, s in inner)
        offset += size
        alignment = max(alignment, align)
    return out, (offset + alignment - 1) // alignment * alignment


def struct_offsets(release: Release, struct: str, wanted: dict[str, str]) -> dict[str, int]:
    """{key: offset} of the fields whose path ends with each wanted name; empty unless all are
    found and agree for 4- and 8-byte pointers."""
    found: dict[str, int] = {}
    try:
        layouts = [layout(release, struct, p) for p in (4, 8)]
    except KeyError:
        return {}
    for key, suffix in wanted.items():
        at = [
            {o for path, o, _ in fields if path == suffix or path.endswith("." + suffix)}
            for fields in layouts
        ]
        if any(len(a) != 1 for a in at) or at[0] != at[1]:
            return {}
        found[key] = next(iter(at[0]))
    return found


# ------------------------------------------------------------------------- name tables

_MD_LABELS = {
    "MD2": "MD2",
    "MD4": "MD4",
    "MD5": "MD5",
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "RIPEMD160": "RIPEMD-160",
    "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
}
# The cipher type's last word -> mode (mbedtls_cipher_type_t names end in their mode).
_CIPHER_MODES = {
    "ECB": "ECB",
    "CBC": "CBC",
    "CFB128": "CFB",
    "CFB8": "CFB",
    "OFB": "OFB",
    "CTR": "CTR",
    "GCM": "GCM",
    "CCM": "CCM",
    "XTS": "XTS",
    "KW": "KW",
    "KWP": "KWP",
    "STAR_NO_TAG": "CCM*",
}
_CIPHER_IDS = {
    "AES": "AES",
    "DES": "DES",
    "3DES": "DES-EDE3",
    "CAMELLIA": "CAMELLIA",
    "ARIA": "ARIA",
    "BLOWFISH": "BLOWFISH",
    "ARC4": "ARC4",
    "CHACHA20": "CHACHA20",
}
_MODE_LABELS = {
    "ECB": "ECB",
    "CBC": "CBC",
    "CFB": "CFB",
    "CFB8": "CFB",
    "OFB": "OFB",
    "CTR": "CTR",
    "GCM": "GCM",
    "CCM": "CCM",
    "XTS": "XTS",
    "KW": "KW",
    "KWP": "KWP",
    "CCM_STAR_NO_TAG": "CCM*",
}
_PADDING_LABELS = {
    "PKCS7": "PKCS7",
    "ONE_AND_ZEROS": "ISO/IEC 7816-4",
    "ZEROS_AND_LEN": "ANSI X9.23",
    "ZEROS": "zeros",
    "NONE": "none",
}
_ECP_LABELS = {
    "SECP192R1": "P-192",
    "SECP224R1": "P-224",
    "SECP256R1": "P-256",
    "SECP384R1": "P-384",
    "SECP521R1": "P-521",
    "BP256R1": "brainpoolP256r1",
    "BP384R1": "brainpoolP384r1",
    "BP512R1": "brainpoolP512r1",
    "CURVE25519": "X25519",
    "SECP192K1": "secp192k1",
    "SECP224K1": "secp224k1",
    "SECP256K1": "secp256k1",
    "CURVE448": "X448",
}
_PK_LABELS = {
    "RSA": "RSA",
    "ECKEY": "EC",
    "ECKEY_DH": "ECDH",
    "ECDSA": "ECDSA",
    "RSA_ALT": "RSA",
    "RSASSA_PSS": "RSA-PSS",
}
_RSA_PADDING_LABELS = {"PKCS_V15": "PKCS1v15", "PKCS_V21": "PKCS1v21 (OAEP/PSS)"}
_SSL_MINOR_LABELS = {"0": "SSL 3.0", "1": "TLS 1.0", "2": "TLS 1.1", "3": "TLS 1.2", "4": "TLS 1.3"}
_TLS_VERSION_LABELS = {"TLS1_2": "TLS 1.2", "TLS1_3": "TLS 1.3"}
_SHA3_LABELS = {
    "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
}

# PSA Crypto: algorithm macros -> what they say (fields), by family of macro.
_PSA_HASHES = {
    "MD5": "MD5",
    "RIPEMD160": "RIPEMD-160",
    "SHA_1": "SHA-1",
    "SHA_224": "SHA-224",
    "SHA_256": "SHA-256",
    "SHA_384": "SHA-384",
    "SHA_512": "SHA-512",
    "SHA_512_224": "SHA-512/224",
    "SHA_512_256": "SHA-512/256",
    "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "SHAKE256_512": "SHAKE256-512",
    "SM3": "SM3",
}
_PSA_PLAIN: dict[str, dict[str, str]] = {
    "CBC_MAC": {"algorithm": "CBC-MAC"},
    "CMAC": {"algorithm": "CMAC"},
    "STREAM_CIPHER": {"mode": "stream"},
    "CTR": {"mode": "CTR"},
    "CFB": {"mode": "CFB"},
    "OFB": {"mode": "OFB"},
    "XTS": {"mode": "XTS"},
    "ECB_NO_PADDING": {"mode": "ECB", "padding": "none"},
    "CBC_NO_PADDING": {"mode": "CBC", "padding": "none"},
    "CBC_PKCS7": {"mode": "CBC", "padding": "PKCS7"},
    "CCM_STAR_NO_TAG": {"mode": "CCM*"},
    "CCM": {"mode": "CCM"},
    "GCM": {"mode": "GCM"},
    "CHACHA20_POLY1305": {"algorithm": "CHACHA20-POLY1305"},
    "RSA_PKCS1V15_CRYPT": {"algorithm": "RSA", "padding": "PKCS1v15"},
    "RSA_PKCS1V15_SIGN_RAW": {"algorithm": "RSA", "padding": "PKCS1v15"},
    "ECDSA_ANY": {"algorithm": "ECDSA"},
    "PURE_EDDSA": {"algorithm": "EdDSA"},
    "ED25519PH": {"algorithm": "Ed25519ph", "hash_algorithm": "SHA-512"},
    "ED448PH": {"algorithm": "Ed448ph", "hash_algorithm": "SHAKE256-512"},
    "FFDH": {"algorithm": "FFDH"},
    "ECDH": {"algorithm": "ECDH"},
    "PBKDF2_AES_CMAC_PRF_128": {"algorithm": "PBKDF2-AES-CMAC-PRF-128"},
    "TLS12_ECJPAKE_TO_PMS": {"algorithm": "TLS1.2-ECJPAKE-to-PMS"},
}
_PSA_HASHED: dict[str, dict[str, str]] = {
    "HMAC": {"algorithm": "HMAC"},
    "RSA_PKCS1V15_SIGN": {"algorithm": "RSA", "padding": "PKCS1v15"},
    "RSA_PSS": {"algorithm": "RSA", "padding": "PSS"},
    "RSA_PSS_ANY_SALT": {"algorithm": "RSA", "padding": "PSS"},
    "ECDSA": {"algorithm": "ECDSA"},
    "DETERMINISTIC_ECDSA": {"algorithm": "ECDSA"},
    "RSA_OAEP": {"algorithm": "RSA", "padding": "OAEP"},
    "HKDF": {"algorithm": "HKDF"},
    "HKDF_EXTRACT": {"algorithm": "HKDF"},
    "HKDF_EXPAND": {"algorithm": "HKDF"},
    "TLS12_PRF": {"algorithm": "TLS1.2-PRF"},
    "TLS12_PSK_TO_MS": {"algorithm": "TLS1.2-PSK-to-MS"},
    "PBKDF2_HMAC": {"algorithm": "PBKDF2"},
    "JPAKE": {"algorithm": "J-PAKE"},
}
_PSA_KDF_FOR_AGREEMENT = ("HKDF", "TLS12_PRF", "TLS12_PSK_TO_MS")
_PSA_KEY_TYPES = {
    "AES": "AES",
    "ARIA": "ARIA",
    "CAMELLIA": "CAMELLIA",
    "CHACHA20": "CHACHA20",
    "DES": "DES",
    "ARC4": "ARC4",
    "SM4": "SM4",
    "HMAC": "HMAC",
    "RSA_KEY_PAIR": "RSA",
    "RSA_PUBLIC_KEY": "RSA",
}
# PSA curve / group family -> (algorithm, {key bits: curve}).
_PSA_ECC_FAMILIES = {
    "SECP_R1": ("EC", {192: "P-192", 224: "P-224", 256: "P-256", 384: "P-384", 521: "P-521"}),
    "SECP_K1": ("EC", {192: "secp192k1", 224: "secp224k1", 256: "secp256k1"}),
    "BRAINPOOL_P_R1": ("EC", {b: f"brainpoolP{b}r1" for b in (160, 192, 224, 256, 320, 384, 512)}),
    "MONTGOMERY": ("XDH", {255: "X25519", 448: "X448"}),
    "TWISTED_EDWARDS": ("EdDSA", {255: "Ed25519", 448: "Ed448"}),
}
_PSA_DH_FAMILIES = {"RFC7919": ("DH", {b: f"ffdhe{b}" for b in (2048, 3072, 4096, 6144, 8192)})}
_LMS_PREFIXES = {"MBEDTLS_LMS_": "LMS_", "MBEDTLS_LMOTS_": "LMOTS_"}


def _by_suffix(members: dict[str, int], prefix: str, labels: dict[str, str]) -> dict[int, str]:
    return {
        v: labels[k[len(prefix) :]]
        for k, v in members.items()
        if k.startswith(prefix) and k[len(prefix) :] in labels
    }


def _cipher_types(release: Release) -> dict[int, dict[str, object]]:
    """mbedtls_cipher_type_t -> algorithm (spelled as OpenSSL's getters: AES-128-GCM), mode and
    key size where the name states them."""
    out: dict[int, dict[str, object]] = {}
    for name, value in release.enums.get("mbedtls_cipher_type_t", {}).items():
        rest = name.removeprefix("MBEDTLS_CIPHER_")
        if rest in ("NONE", "NULL"):
            continue
        entry: dict[str, object] = {"algorithm": rest.replace("_", "-")}
        mode = next((m for k, m in _CIPHER_MODES.items() if rest.endswith("_" + k)), None)
        if mode:
            entry["mode"] = mode
        bits = re.match(r"^[A-Z]+_(\d+)_", rest + "_")
        if bits and mode != "XTS":  # AES-128-XTS takes two 128-bit keys: no single key size
            entry["key_size"] = int(bits.group(1))
        out[value] = entry
    return out


def psa_algorithms(release: Release) -> dict[int, dict[str, str]]:
    """Every PSA algorithm value the release's macros make, with what it says: plain
    algorithms, hash-parameterised ones for every hash, key agreements with every KDF."""
    out: dict[int, dict[str, str]] = {}
    hashes: dict[str, int] = {}
    for key, label in _PSA_HASHES.items():
        if f"PSA_ALG_{key}" in release.numbers:
            hashes[label] = release.numbers[f"PSA_ALG_{key}"]
            out[hashes[label]] = {"algorithm": label}
    for key, fields in _PSA_PLAIN.items():
        if f"PSA_ALG_{key}" in release.numbers:
            out[release.numbers[f"PSA_ALG_{key}"]] = dict(fields)
    kdfs: list[tuple[int, str]] = []
    for key, fields in _PSA_HASHED.items():
        macro = f"PSA_ALG_{key}"
        if macro not in release.header.macros:
            continue
        for label, number in hashes.items():
            value = value_of(f"{macro}({number})", release)
            out[value] = {**fields, "hash_algorithm": label}
            if key in _PSA_KDF_FOR_AGREEMENT:
                kdfs.append((value, label))
    if "PSA_ALG_KEY_AGREEMENT" in release.header.macros:
        for agreement in ("ECDH", "FFDH"):
            if f"PSA_ALG_{agreement}" not in release.numbers:
                continue
            ka = release.numbers[f"PSA_ALG_{agreement}"]
            for kdf, label in kdfs:
                value = value_of(f"PSA_ALG_KEY_AGREEMENT({ka}, {kdf})", release)
                out[value] = {"algorithm": agreement, "hash_algorithm": label}
    return out


def psa_key_types(release: Release) -> tuple[dict[int, list[str]], dict[str, dict[int, str]]]:
    """PSA key type -> [algorithm, curve family or ""]; family -> {bits: curve}."""
    types: dict[int, list[str]] = {}
    curves: dict[str, dict[int, str]] = {}
    for key, label in _PSA_KEY_TYPES.items():
        if f"PSA_KEY_TYPE_{key}" in release.numbers:
            types[release.numbers[f"PSA_KEY_TYPE_{key}"]] = [label, ""]
    for kind, families in (("ECC", _PSA_ECC_FAMILIES), ("DH", _PSA_DH_FAMILIES)):
        for family, (label, by_bits) in families.items():
            constant = f"PSA_{kind}_FAMILY_{family}"
            if constant not in release.numbers:
                continue
            curves[family] = by_bits
            for pair in ("KEY_PAIR", "PUBLIC_KEY"):
                macro = f"PSA_KEY_TYPE_{kind}_{pair}"
                if macro in release.header.macros:
                    number = release.numbers[constant]
                    types[value_of(f"{macro}({number})", release)] = [label, family]
    return types, curves


def tables(release: Release) -> dict[str, Table]:
    """Every number table of one release (empty tables left out)."""
    enums, numbers = release.enums, release.numbers
    lms: dict[int, str] = {}
    for type_name, members in enums.items():
        if type_name.startswith(("mbedtls_lms_", "mbedtls_lmots_")):
            for member, value in members.items():
                for prefix, label in _LMS_PREFIXES.items():
                    if member.startswith(prefix) and "SHA256" in member:
                        lms.setdefault(value, label + member[len(prefix) :])
    out: dict[str, Table] = {
        "mbedtls_md": _by_suffix(enums.get("mbedtls_md_type_t", {}), "MBEDTLS_MD_", _MD_LABELS),
        "mbedtls_cipher_type": _cipher_types(release),
        "mbedtls_cipher_id": _by_suffix(
            enums.get("mbedtls_cipher_id_t", {}), "MBEDTLS_CIPHER_ID_", _CIPHER_IDS
        ),
        "mbedtls_mode": _by_suffix(
            enums.get("mbedtls_cipher_mode_t", {}), "MBEDTLS_MODE_", _MODE_LABELS
        ),
        "mbedtls_padding": _by_suffix(
            enums.get("mbedtls_cipher_padding_t", {}), "MBEDTLS_PADDING_", _PADDING_LABELS
        ),
        "mbedtls_ecp": _by_suffix(
            enums.get("mbedtls_ecp_group_id", {}), "MBEDTLS_ECP_DP_", _ECP_LABELS
        ),
        "mbedtls_pk": _by_suffix(enums.get("mbedtls_pk_type_t", {}), "MBEDTLS_PK_", _PK_LABELS),
        "mbedtls_rsa_padding": base._prefixed(numbers, "MBEDTLS_RSA_", "", _RSA_PADDING_LABELS),
        "mbedtls_ssl_minor": {
            numbers[f"MBEDTLS_SSL_MINOR_VERSION_{k}"]: v
            for k, v in _SSL_MINOR_LABELS.items()
            if f"MBEDTLS_SSL_MINOR_VERSION_{k}" in numbers
        },
        "mbedtls_tls_version": _by_suffix(
            enums.get("mbedtls_ssl_protocol_version", {}),
            "MBEDTLS_SSL_VERSION_",
            _TLS_VERSION_LABELS,
        ),
        "mbedtls_sha3": _by_suffix(enums.get("mbedtls_sha3_id", {}), "MBEDTLS_", _SHA3_LABELS),
        "mbedtls_lms": lms,
    }
    if "PSA_ALG_SHA_256" in numbers:
        types, curves = psa_key_types(release)
        out["psa_alg"] = psa_algorithms(release)
        out["psa_key_type"] = types
        out["psa_curves"] = curves
        out["psa_key_attributes"] = struct_offsets(
            release, "psa_key_attributes_s", {"type": "type", "bits": "bits", "alg": "policy.alg"}
        )
    out["mbedtls_ssl_config"] = struct_offsets(
        release, "mbedtls_ssl_config", {"max": "max_tls_version", "min": "min_tls_version"}
    )
    # The struct's first two fields are what the inline setters write; anything else is a
    # layout the rules do not read (2.x keeps versions as bytes deep in the struct).
    if out["mbedtls_ssl_config"] != {"max": 0, "min": 4}:
        out["mbedtls_ssl_config"] = {}
    return {k: v for k, v in out.items() if v}


def _agreed(per_release: list[Table]) -> Table:
    """Entries every release that has the table agrees on (nested values compared whole). A
    struct layout agrees field by field: PSA's key type and bits sit at 0 and 2 in every
    release, the policy's algorithm at 16 in 2.28 and 12 in 3.6 -- kept per family only."""
    out: Table = {}
    dropped: set[Any] = set()
    for table in per_release:
        for key, value in table.items():
            if key in out and out[key] != value:
                dropped.add(key)
            out.setdefault(key, value)
    for key in dropped:
        del out[key]
    return out


# --------------------------------------------------------------------------- families


def families(releases: list[Release]) -> dict[str, list[Release]]:
    """Releases with the same sonames -> one family, named by its release lines."""
    by_sonames: dict[tuple[str, ...], list[Release]] = {}
    for r in releases:
        by_sonames.setdefault(r.sonames, []).append(r)
    return {"mbedtls-" + "+".join(r.line for r in group): group for group in by_sonames.values()}


# ------------------------------------------------------------------------ the API table


@dataclass(frozen=True)
class A:
    """An argument, by its parameter name in the prototype."""

    name: str
    field: str
    decode: str
    unit: str = ""


@dataclass(frozen=True)
class W:
    """A condition: the argument named `name` is the header constant `const` (or `value`)."""

    name: str
    const: str = ""
    value: int | None = None


@dataclass(frozen=True)
class Api:
    name: str
    algorithm: str = ""
    operation: str = ""
    args: tuple[A, ...] = ()
    implies: tuple[tuple[str, str], ...] = ()
    when: tuple[W, ...] = ()
    variant: str = ""  # id suffix of a `when` reading
    note: str = ""


def _api(
    name: str,
    algorithm: str = "",
    operation: str = "",
    *args: A,
    when: tuple[W, ...] = (),
    variant: str = "",
    note: str = "",
    **implies: str,
) -> Api:
    return Api(
        name, algorithm, operation, args, tuple(sorted(implies.items())), when, variant, note
    )


def _bits(name: str) -> A:
    return A(name, "key_size", "c_size", "bits")


def _bytes(name: str, field_name: str) -> A:
    return A(name, field_name, "c_size", "bytes")


_MD = "mbedtls_md"
_HASH = A("md_alg", "hash_algorithm", _MD)
_ALG = (
    A("alg", "algorithm", "psa_alg"),
    A("alg", "hash_algorithm", "psa_alg_hash"),
    A("alg", "mode", "psa_alg_mode"),
    A("alg", "padding", "psa_alg_padding"),
)
_ATTRS = (
    A("attributes", "algorithm", "psa_attr_algorithm"),
    A("attributes", "key_size", "psa_attr_bits", "bits"),
    A("attributes", "curve", "psa_attr_curve"),
    A("attributes", "hash_algorithm", "psa_attr_hash"),
    A("attributes", "mode", "psa_attr_mode"),
    A("attributes", "padding", "psa_attr_padding"),
)


def _sha_variants(stem: str, flag: str, labels: tuple[str, str], one_shot: bool) -> list[Api]:
    """`mbedtls_sha256_starts(ctx, is224)` and friends: the flag picks the hash."""
    names = (
        [f"mbedtls_{stem}", f"mbedtls_{stem}_ret"]
        if one_shot
        else [f"mbedtls_{stem}_starts", f"mbedtls_{stem}_starts_ret"]
    )
    return [
        _api(n, label, "digest", when=(W(flag, value=v),), variant=label.lower())
        for n in names
        for v, label in ((0, labels[0]), (1, labels[1]))
    ]


APIS: tuple[Api, ...] = (
    # --- block ciphers by name
    *(
        _api(f"mbedtls_{c}_setkey_{d}", label, op, _bits("keybits"))
        for c, label in (("aes", "AES"), ("camellia", "CAMELLIA"), ("aria", "ARIA"))
        for d, op in (("enc", "encrypt"), ("dec", "decrypt"))
    ),
    *(
        _api(f"mbedtls_aes_xts_setkey_{d}", "AES", op, mode="XTS")
        for d, op in (("enc", "encrypt"), ("dec", "decrypt"))
    ),
    _api("mbedtls_des_setkey_enc", "DES", "encrypt"),
    _api("mbedtls_des_setkey_dec", "DES", "decrypt"),
    _api("mbedtls_des3_set2key_enc", "DES-EDE", "encrypt"),
    _api("mbedtls_des3_set2key_dec", "DES-EDE", "decrypt"),
    _api("mbedtls_des3_set3key_enc", "DES-EDE3", "encrypt"),
    _api("mbedtls_des3_set3key_dec", "DES-EDE3", "decrypt"),
    _api(
        "mbedtls_gcm_setkey",
        "",
        "",
        A("cipher", "algorithm", "mbedtls_cipher_id"),
        _bits("keybits"),
        mode="GCM",
    ),
    _api(
        "mbedtls_ccm_setkey",
        "",
        "",
        A("cipher", "algorithm", "mbedtls_cipher_id"),
        _bits("keybits"),
        mode="CCM",
    ),
    _api(
        "mbedtls_nist_kw_setkey",
        "",
        "",
        A("cipher", "algorithm", "mbedtls_cipher_id"),
        _bits("keybits"),
        mode="KW",
    ),
    _api("mbedtls_chachapoly_setkey", "CHACHA20-POLY1305", ""),
    _api("mbedtls_chacha20_setkey", "CHACHA20", ""),
    _api("mbedtls_gcm_starts", "", "", _bytes("iv_len", "nonce_size"), mode="GCM"),
    _api(
        "mbedtls_gcm_crypt_and_tag",
        "",
        "",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
        mode="GCM",
    ),
    _api(
        "mbedtls_ccm_encrypt_and_tag",
        "",
        "encrypt",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
        mode="CCM",
    ),
    _api(
        "mbedtls_ccm_auth_decrypt",
        "",
        "decrypt",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
        mode="CCM",
    ),
    _api("mbedtls_cipher_cmac_starts", "CMAC", "mac", _bits("keybits")),
    # --- the generic cipher layer
    _api(
        "mbedtls_cipher_info_from_type",
        "",
        "",
        A("cipher_type", "algorithm", "mbedtls_cipher"),
        A("cipher_type", "mode", "mbedtls_cipher_mode"),
        A("cipher_type", "key_size", "mbedtls_cipher_bits", "bits"),
    ),
    _api("mbedtls_cipher_info_from_string", "", "", A("cipher_name", "algorithm", "openssl_name")),
    _api(
        "mbedtls_cipher_info_from_values",
        "",
        "",
        A("cipher_id", "algorithm", "mbedtls_cipher_id"),
        _bits("key_bitlen"),
        A("mode", "mode", "mbedtls_mode"),
    ),
    _api("mbedtls_cipher_setup_psa", "", "", _bytes("taglen", "tag_size")),
    _api("mbedtls_cipher_setkey", "", "", _bits("key_bitlen")),
    _api("mbedtls_cipher_set_iv", "", "", _bytes("iv_len", "nonce_size")),
    _api("mbedtls_cipher_set_padding_mode", "", "", A("mode", "padding", "mbedtls_padding")),
    _api(
        "mbedtls_cipher_auth_encrypt_ext",
        "",
        "encrypt",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
    ),
    _api(
        "mbedtls_cipher_auth_decrypt_ext",
        "",
        "decrypt",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
    ),
    _api(
        "mbedtls_cipher_auth_encrypt",
        "",
        "encrypt",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
    ),
    _api(
        "mbedtls_cipher_auth_decrypt",
        "",
        "decrypt",
        _bytes("iv_len", "nonce_size"),
        _bytes("tag_len", "tag_size"),
    ),
    # --- digests and MACs
    _api("mbedtls_md_info_from_type", "", "digest", A("md_type", "algorithm", _MD)),
    _api("mbedtls_md_info_from_string", "", "digest", A("md_name", "algorithm", "openssl_name")),
    _api("mbedtls_md_setup", "", "digest"),
    _api("mbedtls_md_setup", "HMAC", "mac", when=(W("hmac", value=1),), variant="hmac"),
    _api("mbedtls_md_hmac_starts", "HMAC", "mac", _bytes("keylen", "key_size")),
    _api("mbedtls_md_hmac", "HMAC", "mac", _bytes("keylen", "key_size")),
    *(
        _api(f"mbedtls_{h}{suffix}", label, "digest")
        for h, label in (
            ("sha1", "SHA-1"),
            ("md5", "MD5"),
            ("md4", "MD4"),
            ("md2", "MD2"),
            ("ripemd160", "RIPEMD-160"),
        )
        for suffix in ("_starts", "_starts_ret", "", "_ret")
    ),
    *_sha_variants("sha256", "is224", ("SHA-256", "SHA-224"), one_shot=False),
    *_sha_variants("sha256", "is224", ("SHA-256", "SHA-224"), one_shot=True),
    *_sha_variants("sha512", "is384", ("SHA-512", "SHA-384"), one_shot=False),
    *_sha_variants("sha512", "is384", ("SHA-512", "SHA-384"), one_shot=True),
    _api("mbedtls_sha3_starts", "", "digest", A("id", "algorithm", "mbedtls_sha3")),
    _api("mbedtls_sha3", "", "digest", A("id", "algorithm", "mbedtls_sha3")),
    # --- RSA
    _api(
        "mbedtls_rsa_init",
        "RSA",
        "",
        A("padding", "padding", "mbedtls_rsa_padding"),
        A("hash_id", "hash_algorithm", _MD),
    ),
    _api(
        "mbedtls_rsa_set_padding",
        "RSA",
        "",
        A("padding", "padding", "mbedtls_rsa_padding"),
        A("hash_id", "hash_algorithm", _MD),
    ),
    _api("mbedtls_rsa_gen_key", "RSA", "keygen", _bits("nbits")),
    _api(
        "mbedtls_rsa_import_raw",
        "RSA",
        "",
        _bytes("N_len", "key_size"),
        note="the modulus's length in bytes",
    ),
    _api("mbedtls_rsa_pkcs1_sign", "RSA", "sign", _HASH),
    _api("mbedtls_rsa_pkcs1_verify", "RSA", "verify", _HASH),
    _api("mbedtls_rsa_rsassa_pkcs1_v15_sign", "RSA", "sign", _HASH, padding="PKCS1v15"),
    _api("mbedtls_rsa_rsassa_pkcs1_v15_verify", "RSA", "verify", _HASH, padding="PKCS1v15"),
    _api("mbedtls_rsa_rsassa_pss_sign", "RSA", "sign", _HASH, padding="PSS"),
    _api(
        "mbedtls_rsa_rsassa_pss_sign_ext",
        "RSA",
        "sign",
        _HASH,
        _bytes("saltlen", "salt_size"),
        padding="PSS",
    ),
    _api("mbedtls_rsa_rsassa_pss_verify", "RSA", "verify", _HASH, padding="PSS"),
    _api(
        "mbedtls_rsa_rsassa_pss_verify_ext",
        "RSA",
        "verify",
        _HASH,
        _bytes("expected_salt_len", "salt_size"),
        padding="PSS",
    ),
    # --- elliptic curves
    _api("mbedtls_ecp_group_load", "EC", "", A("id", "curve", "mbedtls_ecp")),
    _api("mbedtls_ecp_gen_key", "EC", "keygen", A("grp_id", "curve", "mbedtls_ecp")),
    _api("mbedtls_ecp_read_key", "EC", "", A("grp_id", "curve", "mbedtls_ecp")),
    _api("mbedtls_ecdsa_genkey", "ECDSA", "keygen", A("gid", "curve", "mbedtls_ecp")),
    _api("mbedtls_ecdh_setup", "ECDH", "key-agreement", A("grp_id", "curve", "mbedtls_ecp")),
    _api("mbedtls_ecdsa_write_signature", "ECDSA", "sign", _HASH),
    _api("mbedtls_ecdsa_sign_det", "ECDSA", "sign", _HASH),
    _api("mbedtls_ecdsa_sign_det_ext", "ECDSA", "sign", _HASH),
    # --- pk
    _api("mbedtls_pk_info_from_type", "", "", A("pk_type", "algorithm", "mbedtls_pk")),
    _api("mbedtls_pk_sign", "", "sign", _HASH),
    _api("mbedtls_pk_verify", "", "verify", _HASH),
    _api("mbedtls_pk_sign_ext", "", "sign", A("pk_type", "algorithm", "mbedtls_pk"), _HASH),
    _api("mbedtls_pk_verify_ext", "", "verify", A("type", "algorithm", "mbedtls_pk"), _HASH),
    # --- KDFs and DRBGs
    _api(
        "mbedtls_pkcs5_pbkdf2_hmac",
        "PBKDF2",
        "derive",
        _bytes("slen", "salt_size"),
        A("iteration_count", "iterations", "c_size"),
        _bytes("key_length", "output_size"),
    ),
    _api(
        "mbedtls_pkcs5_pbkdf2_hmac_ext",
        "PBKDF2",
        "derive",
        A("md_type", "hash_algorithm", _MD),
        _bytes("slen", "salt_size"),
        A("iteration_count", "iterations", "c_size"),
        _bytes("key_length", "output_size"),
    ),
    _api(
        "mbedtls_pkcs12_derivation",
        "PKCS12-KDF",
        "derive",
        A("mbedtls_md", "hash_algorithm", _MD),
        _bytes("saltlen", "salt_size"),
        A("iterations", "iterations", "c_size"),
        _bytes("datalen", "output_size"),
    ),
    _api(
        "mbedtls_hkdf",
        "HKDF",
        "derive",
        _bytes("salt_len", "salt_size"),
        _bytes("okm_len", "output_size"),
    ),
    _api("mbedtls_hkdf_extract", "HKDF", "derive", _bytes("salt_len", "salt_size")),
    _api("mbedtls_hkdf_expand", "HKDF", "derive", _bytes("okm_len", "output_size")),
    _api("mbedtls_ctr_drbg_seed", "CTR_DRBG", "generate"),
    _api("mbedtls_ctr_drbg_seed_entropy_len", "CTR_DRBG", "generate"),
    _api("mbedtls_hmac_drbg_seed", "HMAC_DRBG", "generate"),
    _api("mbedtls_hmac_drbg_seed_buf", "HMAC_DRBG", "generate"),
    # --- LMS (post-quantum, hash-based; 3.3+)
    _api(
        "mbedtls_lms_generate_private_key",
        "LMS",
        "keygen",
        A("type", "parameter_set", "mbedtls_lms"),
        A("otstype", "parameter_set", "mbedtls_lms"),
    ),
    # --- TLS
    _api(
        "mbedtls_ssl_config_defaults",
        "TLS",
        "config",
        when=(W("transport", "MBEDTLS_SSL_TRANSPORT_STREAM"),),
        variant="stream",
    ),
    _api(
        "mbedtls_ssl_config_defaults",
        "DTLS",
        "config",
        when=(W("transport", "MBEDTLS_SSL_TRANSPORT_DATAGRAM"),),
        variant="datagram",
    ),
    *(
        _api(
            f"mbedtls_ssl_conf_{b}_version",
            "TLS",
            "config",
            A("minor", "tls_versions", "mbedtls_ssl_minor"),
            when=(W("major", "MBEDTLS_SSL_MAJOR_VERSION_3"),),
        )
        for b in ("min", "max")
    ),
    *(
        _api(
            f"mbedtls_ssl_conf_{b}_tls_version",
            "TLS",
            "config",
            A("tls_version", "tls_versions", "mbedtls_tls_version"),
        )
        for b in ("min", "max")
    ),
    _api(
        "mbedtls_ssl_setup",
        "TLS",
        "config",
        A("conf", "tls_versions", "mbedtls_ssl_config_min"),
        A("conf", "tls_versions", "mbedtls_ssl_config_max"),
        note="the versions the inline setters stored into a mbedtls_ssl_config on the stack",
    ),
    _api(
        "mbedtls_ssl_conf_ciphersuites",
        "TLS",
        "config",
        A("ciphersuites", "cipher_suites", "tls_suite_id_list"),
    ),
    _api(
        "mbedtls_ssl_conf_ciphersuites_for_version",
        "TLS",
        "config",
        A("ciphersuites", "cipher_suites", "tls_suite_id_list"),
    ),
    _api(
        "mbedtls_ssl_conf_groups", "TLS", "config", A("groups", "tls_groups", "tls_group_id_list")
    ),
    _api("mbedtls_ssl_conf_curves", "TLS", "config", A("curves", "tls_groups", "mbedtls_ecp_list")),
    _api(
        "mbedtls_ssl_conf_sig_hashes",
        "TLS",
        "config",
        A("hashes", "hash_algorithm", "mbedtls_md_list"),
    ),
    _api("mbedtls_ssl_conf_dhm_min_bitlen", "TLS", "config", _bits("bitlen")),
    # --- PSA Crypto
    _api("psa_hash_setup", "", "digest", *_ALG),
    _api("psa_hash_compute", "", "digest", *_ALG),
    _api("psa_hash_compare", "", "digest", *_ALG),
    *(
        _api(f"psa_mac_{f}", "", "mac", *_ALG)
        for f in ("compute", "verify", "sign_setup", "verify_setup")
    ),
    *(
        _api(f"psa_cipher_{f}", "", op, *_ALG)
        for f, op in (
            ("encrypt", "encrypt"),
            ("decrypt", "decrypt"),
            ("encrypt_setup", "encrypt"),
            ("decrypt_setup", "decrypt"),
        )
    ),
    _api("psa_cipher_set_iv", "", "", _bytes("iv_length", "nonce_size")),
    *(
        _api(f"psa_aead_{f}", "", op, *_ALG, _bytes("nonce_length", "nonce_size"))
        for f, op in (("encrypt", "encrypt"), ("decrypt", "decrypt"))
    ),
    *(
        _api(f"psa_aead_{f}", "", op, *_ALG)
        for f, op in (("encrypt_setup", "encrypt"), ("decrypt_setup", "decrypt"))
    ),
    _api("psa_aead_set_nonce", "", "", _bytes("nonce_length", "nonce_size")),
    *(
        _api(f"psa_{f}", "", op, *_ALG)
        for f, op in (
            ("sign_message", "sign"),
            ("verify_message", "verify"),
            ("sign_hash", "sign"),
            ("verify_hash", "verify"),
            ("sign_hash_start", "sign"),
            ("verify_hash_start", "verify"),
            ("asymmetric_encrypt", "encrypt"),
            ("asymmetric_decrypt", "decrypt"),
            ("raw_key_agreement", "key-agreement"),
            ("key_derivation_setup", "derive"),
        )
    ),
    _api("psa_key_agreement", "", "key-agreement", *_ALG, *_ATTRS),
    _api(
        "psa_key_derivation_input_integer",
        "",
        "derive",
        A("value", "iterations", "c_size"),
        when=(W("step", "PSA_KEY_DERIVATION_INPUT_COST"),),
        variant="cost",
    ),
    _api(
        "psa_key_derivation_input_bytes",
        "",
        "derive",
        _bytes("data_length", "salt_size"),
        when=(W("step", "PSA_KEY_DERIVATION_INPUT_SALT"),),
        variant="salt",
    ),
    *(
        _api(f, "", op, *_ATTRS)
        for f, op in (
            ("psa_generate_key", "keygen"),
            ("psa_generate_key_custom", "keygen"),
            ("psa_generate_key_ext", "keygen"),
            ("psa_import_key", ""),
            ("psa_copy_key", ""),
            ("psa_key_derivation_output_key", "derive"),
            ("psa_key_derivation_output_key_custom", "derive"),
            ("psa_key_derivation_output_key_ext", "derive"),
        )
    ),
    # static inline in mbedTLS's headers: a call only where the compiler did not inline them
    _api("psa_set_key_type", "", "", A("type", "algorithm", "psa_key_type")),
    _api("psa_set_key_bits", "", "", _bits("bits")),
    _api("psa_set_key_algorithm", "", "", *_ALG),
    _api(
        "psa_set_key_enrollment_algorithm",
        "",
        "",
        A("alg2", "algorithm", "psa_alg"),
        A("alg2", "hash_algorithm", "psa_alg_hash"),
    ),
)

# Decoder -> the tables it reads (a decoder with none is not release-specific).
DECODER_TABLES: dict[str, tuple[str, ...]] = {
    "mbedtls_md": ("mbedtls_md",),
    "mbedtls_md_list": ("mbedtls_md",),
    "mbedtls_cipher": ("mbedtls_cipher_type",),
    "mbedtls_cipher_mode": ("mbedtls_cipher_type",),
    "mbedtls_cipher_bits": ("mbedtls_cipher_type",),
    "mbedtls_cipher_id": ("mbedtls_cipher_id",),
    "mbedtls_mode": ("mbedtls_mode",),
    "mbedtls_padding": ("mbedtls_padding",),
    "mbedtls_ecp": ("mbedtls_ecp",),
    "mbedtls_ecp_list": ("mbedtls_ecp",),
    "mbedtls_pk": ("mbedtls_pk",),
    "mbedtls_rsa_padding": ("mbedtls_rsa_padding",),
    "mbedtls_ssl_minor": ("mbedtls_ssl_minor",),
    "mbedtls_tls_version": ("mbedtls_tls_version",),
    "mbedtls_sha3": ("mbedtls_sha3",),
    "mbedtls_lms": ("mbedtls_lms",),
    "mbedtls_ssl_config_min": ("mbedtls_ssl_config", "mbedtls_tls_version"),
    "mbedtls_ssl_config_max": ("mbedtls_ssl_config", "mbedtls_tls_version"),
    "psa_alg": ("psa_alg",),
    "psa_alg_hash": ("psa_alg",),
    "psa_alg_mode": ("psa_alg",),
    "psa_alg_padding": ("psa_alg",),
    "psa_key_type": ("psa_key_type",),
    **{
        f"psa_attr_{k}": ("psa_key_attributes", "psa_key_type", "psa_curves", "psa_alg")
        for k in ("algorithm", "bits", "curve", "hash", "mode", "padding")
    },
}


# ------------------------------------------------------------------------------ rules

_PARAM_NAME = re.compile(r"(\w+)\s*(?:\[[^\]]*\])*\s*$")
_FN_POINTER = re.compile(r"\(\s*\*\s*(\w+)\s*\)")


def parameter_names(params: str) -> list[str]:
    """`mbedtls_rsa_context *ctx, int (*f_rng)(void *, unsigned char *, size_t), int nbits`
    -> [ctx, f_rng, nbits]."""
    out = []
    for p in base._split_args(params):
        p = p.strip()
        if p in ("", "void", "..."):
            continue
        pointer = _FN_POINTER.search(p)
        name = pointer.group(1) if pointer else (_PARAM_NAME.search(p) or [None, ""])[1]
        out.append(name or "")
    return out


Reading = tuple[tuple[tuple[int, str, str, str], ...], tuple[tuple[int, int], ...]]


def reading(api: Api, release: Release, report: list[str]) -> Reading | None:
    """((arg position, field, decoder, unit) ...), ((condition position, value) ...)) for one
    release, or None when the release lacks the function or a condition's constant."""
    params = release.params(api.name)
    if params is None:
        return None
    names = parameter_names(params)
    args = []
    for a in api.args:
        if a.name in names:
            args.append((names.index(a.name) + 1, a.field, a.decode, a.unit))
        else:
            report.append(f"{api.name} ({release.name}): no parameter {a.name!r} in ({params})")
    conditions = []
    for w in api.when:
        if w.name not in names:
            report.append(f"{api.name} ({release.name}): no parameter {w.name!r} for a condition")
            return None
        value = w.value if w.value is not None else release.numbers.get(w.const)
        if value is None:
            return None
        conditions.append((names.index(w.name) + 1, value))
    return tuple(args), tuple(conditions)


def _common(readings: list[Reading]) -> Reading | None:
    """What all readings agree on: arguments every one reads at the same position; the
    conditions must be identical (else no common reading)."""
    if not readings:
        return None
    conditions = readings[0][1]
    if any(r[1] != conditions for r in readings):
        return None
    args = tuple(a for a in readings[0][0] if all(a in r[0] for r in readings))
    return args, conditions


def _table_key(decoder: str) -> tuple[str, ...]:
    return DECODER_TABLES.get(decoder, ())


def build_rules(
    releases: list[Release],
    fams: dict[str, list[Release]],
    tabled: dict[str, dict[str, Table]],
) -> tuple[list[dict[str, object]], list[str]]:
    rules: list[dict[str, object]] = []
    report: list[str] = []
    for api in APIS:
        per_release = {r.name: reading(api, r, report) for r in releases}
        present = [x for x in per_release.values() if x is not None]
        if not present:
            report.append(f"{api.name}: declared in no vendored release")
            continue
        fallback = _common(present)
        key = f"mbedtls.{api.name}" + (f".{api.variant}" if api.variant else "")
        inline = any(api.name in r.inline for r in releases)
        if fallback is not None:
            rules.append(_rule(key, api, fallback, ANY, (), inline))
        for family, members in fams.items():
            own = _common([x for r in members if (x := per_release[r.name]) is not None])
            if own is None:
                continue
            # An argument whose table this family lacks (2.28's mbedtls_ssl_config has no
            # version fields) is not read there: its family rule says so instead of leaving the
            # unscoped rule to count it as an argument that gave no value.
            readable = tuple(
                a for a in own[0] if all(tabled.get(t, {}).get(family) for t in _table_key(a[2]))
            )
            if readable != own[0]:
                own = (readable, own[1])
            decoders = {d for _, _, d, _ in own[0]}
            differs = own != fallback or any(
                tabled.get(t, {}).get(family) != tabled.get(t, {}).get(ANY)
                for d in decoders
                for t in _table_key(d)
            )
            if differs:
                rules.append(_rule(f"{key}@{family}", api, own, family, (family,), inline))
    return rules, report


def _rule(
    key: str, api: Api, read: Reading, family: str, abi: tuple[str, ...], inline: bool
) -> dict[str, object]:
    rule: dict[str, object] = {"id": key, "symbols": [api.name]}
    if api.algorithm:
        rule["algorithm"] = api.algorithm
    if api.operation:
        rule["operation"] = api.operation
    if api.implies:
        rule["implies"] = dict(api.implies)
    if read[1]:
        rule["when"] = [{"arg": at, "int": value} for at, value in read[1]]
    if abi:
        rule["library_abi"] = list(abi)
    notes = [api.note] if api.note else []
    if inline:
        notes.append("static inline in some releases: a call only where it was not inlined")
    if notes:
        rule["note"] = "; ".join(notes)
    rule["param"] = [
        {"arg": at, "field": f, "decode": f"{d}:{family}" if d in DECODER_TABLES else d}
        | ({"unit": u} if u else {})
        for at, f, d, u in read[0]
    ]
    return rule


# ------------------------------------------------------------------------------ output


def render_rules(rules: list[dict[str, object]]) -> str:
    lines = [
        "# GENERATED by scripts/generate_c_param_rules_mbedtls.py from vendor/mbedtls-api-headers",
        "# and vendor/qs-knowledge-base (dossier 0022). Do not edit: override in c_rules.toml.",
        "#",
        "# A decoder `name:family` reads that release family's table (`any`: values every",
        "# vendored release agrees on). A rule with `library_abi` applies to a binary that imports",
        "# that family's libraries, and takes precedence over the unscoped rule for the function.",
        "",
    ]
    for rule in rules:
        lines.append("[[rule]]")
        lines.append(f"id = {base._toml_value(rule['id'])}")
        lines.append('origin = "mbedtls-headers"')
        for key in ("algorithm", "operation", "symbols", "implies", "when", "library_abi", "note"):
            if key in rule:
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for p in rule.get("param", []):  # type: ignore[attr-defined]
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list | tuple):
        return [_jsonable(v) for v in value]
    return value


def iana_groups(kb: Path) -> dict[int, str]:
    """TLS supported-group code point -> name, spelled as the OpenSSL decoders spell groups
    (secp256r1 -> P-256), from the IANA registry."""
    aliases = base.group_aliases(kb)
    out: dict[int, str] = {}
    path = base._latest("iana-tls-parameters") / "tls-parameters-8.csv"
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            value, name = row["Value"].strip(), row["Description"].strip()
            if (
                not value.isdigit()
                or not name
                or name.lower().startswith(("reserved", "unassigned"))
            ):
                continue
            out[int(value)] = aliases.get(name.lower(), name)
    return out


def build() -> tuple[str, str, list[str]]:
    root = base._latest("mbedtls-api-headers")
    kb = base._latest("qs-knowledge-base")
    releases = [read_release(d) for d in sorted(p for p in root.iterdir() if p.is_dir())]
    releases.sort(key=lambda r: tuple(int(x) for x in r.name.split(".")))
    fams = families(releases)
    per_release = {r.name: tables(r) for r in releases}
    names = sorted({t for ts in per_release.values() for t in ts})
    tabled: dict[str, dict[str, Table]] = {}
    for t in names:
        tabled[t] = {
            ANY: _agreed([per_release[r.name][t] for r in releases if t in per_release[r.name]])
        }
        for family, members in fams.items():
            own = _agreed([per_release[r.name][t] for r in members if t in per_release[r.name]])
            if own:
                tabled[t][family] = own
        if not tabled[t][ANY]:
            del tabled[t][ANY]
    rules, report = build_rules(releases, fams, tabled)
    sonames: dict[str, list[str]] = {}
    for family, members in fams.items():
        for soname in members[0].sonames:
            sonames.setdefault(soname, []).append(family)
    apis: dict[str, list[str]] = {}
    for library in ("mbedtls", "mbedtls_psa"):
        every, decisions = base.kb_apis(kb, library)
        apis[f"{library}_api"] = sorted(every)
        apis[f"{library}_decisions"] = sorted(decisions)
    document = {
        "generated_by": "scripts/generate_c_param_rules_mbedtls.py (dossier 0022)",
        "families": {f: [r.name for r in members] for f, members in fams.items()},
        "sonames": sonames,
        "tables": tabled,
        "tls_groups": iana_groups(kb),
        **apis,
    }
    tables_text = json.dumps(_jsonable(document), indent=1, ensure_ascii=False) + "\n"
    return render_rules(rules), tables_text, report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print what was not read")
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
