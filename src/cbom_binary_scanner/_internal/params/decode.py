"""Turn the values an engine recovered for an argument into a parameter value.

An engine reports each argument as candidate values of a few kinds (`params/facts.py`):

    {"int": 3072}   {"str": "AES"}   {"len": 32}
    {"fn": "crypto/sha256.New"}   {"sym": "crypto/elliptic.p384"}

`int` is a constant, `len` a Go slice's length, `fn` the function whose result the argument is,
`sym` the named global or function the argument points to. A decoder keeps only the kinds that
can mean its parameter and maps them to names; values it cannot read are dropped, not guessed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from cbom_binary_scanner._internal.artifact_config.tls_policy import parse_cipher_list
from cbom_binary_scanner._internal.params.botan_decode import BOTAN_DECODERS
from cbom_binary_scanner._internal.params.c_constants_generated import (
    GROUP_ALIASES,
    NID_CURVES,
    NID_NAMES,
    PKEY_IDS,
    PSS_SALTLEN,
    RSA_PADDINGS,
)
from cbom_binary_scanner._internal.params.c_constants_generated import (
    TLS_VERSIONS as C_TLS_VERSIONS,
)
from cbom_binary_scanner._internal.params.dotnet_decode import DOTNET_DECODERS
from cbom_binary_scanner._internal.params.go_constants_generated import (
    CRYPTO_HASH,
    TLS_CIPHER_SUITES,
    TLS_GROUPS,
    TLS_VERSIONS,
)
from cbom_binary_scanner._internal.params.js_decode import JS_DECODERS
from cbom_binary_scanner._internal.params.jvm_decode import JVM_DECODERS
from cbom_binary_scanner._internal.params.php_decode import PHP_DECODERS
from cbom_binary_scanner._internal.params.python_decode import PYTHON_DECODERS
from cbom_binary_scanner._internal.params.qt_decode import QT_DECODERS
from cbom_binary_scanner._internal.params.ruby_decode import RUBY_DECODERS
from cbom_binary_scanner._internal.params.rules import RuleSet
from cbom_binary_scanner._internal.params.s2n_decode import S2N_DECODERS
from cbom_binary_scanner._internal.params.win_constants_generated import (
    ALG_IDS,
    CAPI_MODES,
    CNG_ALGORITHMS,
    CNG_BLOBS,
    CNG_CHAINING_MODES,
    CNG_CURVE_NAMES,
    CNG_CURVES,
    SCHANNEL_CRED_PROTOCOLS_AT,
    SCHANNEL_CRED_VERSION,
    SCHANNEL_PROTOCOLS,
)
from cbom_binary_scanner._internal.x1.ciphersuites import lookup

Value = dict[str, object]
Decoded = str | int

_CURVE_TOKENS = (
    (re.compile(r"x25519", re.I), "X25519"),
    (re.compile(r"p-?224", re.I), "P-224"),
    (re.compile(r"p-?256", re.I), "P-256"),
    (re.compile(r"p-?384", re.I), "P-384"),
    (re.compile(r"p-?521", re.I), "P-521"),
)


def as_c_int(n: int) -> int:
    """A 32-bit C `int` the engine read from a 64-bit register: `MOV ESI, -1` leaves
    0xffffffff, which is -1. Values outside 32 bits are left as they are."""
    return n - (1 << 32) if (1 << 31) <= n < (1 << 32) else n


def _ints(values: Sequence[Value], kind: str = "int") -> list[int]:
    return [v[kind] for v in values if isinstance(v.get(kind), int)]  # type: ignore[misc]


def _names(values: Sequence[Value]) -> list[str]:
    return [str(v[k]) for v in values for k in ("fn", "sym") if k in v]


def _table(
    table: dict[int, str], kind: str = "int"
) -> Callable[[Sequence[Value], RuleSet], list[Decoded]]:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        return [table[n] for n in _ints(values, kind) if n in table]

    return decode


def _plain_symbol(name: str) -> str:
    """`crypto/sha256.New·f` (a func value's static closure) -> `crypto/sha256.New`."""
    return re.sub(r"(·f|\.f)$", "", name)


# A hash.Hash value whose constructor was inlined is known only by its concrete type, which the
# interface's method table names:
# `*crypto/internal/fips140/sha256.Digest__implements__hash.Hash__itab`.
# One Go type serves several hashes (sha256.Digest is SHA-224 and SHA-256), so a type gives every
# hash it can be -- candidates, never one guessed value. From the Go standard library's sources.
_HASH_TYPES: dict[str, tuple[str, ...]] = {
    "sha256.Digest": ("SHA-224", "SHA-256"),
    "sha256.digest": ("SHA-224", "SHA-256"),
    "sha512.Digest": ("SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256"),
    "sha512.digest": ("SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256"),
    "sha1.digest": ("SHA-1",),
    "md5.digest": ("MD5",),
    "sha3.Digest": ("SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"),
    "sha3.SHA3": ("SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"),
}
_ITAB = re.compile(r"^\*?(?:[\w./]+/)?(?P<type>\w+\.\w+)__implements__hash\.Hash__itab$")


def hash_func(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A hash constructor passed as a value, or the hash a call returned: named by the digest
    rules themselves (`crypto/sha256.New` is SHA-256 because its rule says so). A hash object
    known only by its type (an inlined constructor) gives the hashes that type implements."""
    out: list[Decoded] = []
    for name in _names(values):
        for rule in rules.for_symbol(_plain_symbol(name)):
            if rule.operation == "digest" and rule.algorithm:
                out.append(rule.algorithm)
        if (m := _ITAB.match(name)) is not None:
            out.extend(_HASH_TYPES.get(m.group("type"), ()))
    return out


def curve_name(text: str) -> str | None:
    """The curve a symbol names: `elliptic.p384`, `(*x25519Curve)`, `nistCurve[...P256Point]`."""
    tail = text.rsplit("/", 1)[-1]
    found = {name for pattern, name in _CURVE_TOKENS if pattern.search(tail)}
    return found.pop() if len(found) == 1 else None


def curve_value(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    out: list[Decoded] = []
    for name in _names(values):
        implied = [
            v for r in rules.for_symbol(_plain_symbol(name)) for f, v in r.implies if f == "curve"
        ]
        curve = implied[0] if implied else curve_name(name)
        if curve:
            out.append(curve)
    return out


def _as_ints(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return list(_ints(values))


def _slice_len(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return list(_ints(values, "len"))


def _kib_bytes(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A memory size in KiB (Argon2's `memory`) -> bytes, the unit `memory_cost` is kept in."""
    return [n * 1024 for n in _ints(values) if n > 0]


def _pow2(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A log2 cost (bcrypt's `cost`, 4..31) -> the rounds it stands for."""
    return [1 << n for n in _ints(values) if 0 < n < 63]


# A golang-jwt signing method, by the package variable passed (`jwt.SigningMethodPS512`):
# (algorithm, hash, padding, curve). The names are RFC 7518's `alg` values.
_JWT_METHODS: dict[str, tuple[str, str, str, str]] = {
    **{f"HS{n}": ("HMAC", f"SHA-{n}", "", "") for n in (256, 384, 512)},
    **{f"RS{n}": ("RSA", f"SHA-{n}", "PKCS1v15", "") for n in (256, 384, 512)},
    **{f"PS{n}": ("RSA", f"SHA-{n}", "PSS", "") for n in (256, 384, 512)},
    "ES256": ("ECDSA", "SHA-256", "", "P-256"),
    "ES384": ("ECDSA", "SHA-384", "", "P-384"),
    "ES512": ("ECDSA", "SHA-512", "", "P-521"),
    "EdDSA": ("Ed25519", "", "", ""),
    "None": ("none", "", "", ""),
}


def _jwt_part(part: int) -> Callable[[Sequence[Value], RuleSet], list[Decoded]]:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        out: list[Decoded] = []
        for name in _names(values):
            method = name.rsplit(".", 1)[-1].removeprefix("SigningMethod")
            fields = _JWT_METHODS.get(method)
            if fields and fields[part]:
                out.append(fields[part])
        return out

    return decode


# --- C (dossier 0020) -------------------------------------------------------------------------


def algorithm_func(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """An object a factory call returned (`EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), ...)`): the
    algorithm that factory's rule names. Only factories without arguments count: an object from
    `EVP_get_cipherbyname(name)` is named by that call's own argument, at that call."""
    return [
        rule.algorithm
        for name in _names(values)
        for rule in rules.for_symbol(_plain_symbol(name))
        if rule.algorithm and not rule.params and not rule.when
    ]


def _strs(values: Sequence[Value]) -> list[str]:
    return [v["str"] for v in values if isinstance(v.get("str"), str)]  # type: ignore[misc]


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:+-]{0,63}")


def openssl_name(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """An algorithm name OpenSSL looks up (`"aes-256-gcm"`, `"SHA256"`, `"RSA"`): spelled as the
    matching getter's rule spells it (`EVP_aes_256_gcm` -> AES-256-GCM, `EVP_sha256` ->
    SHA-256); a name with no getter is reported upper-cased, as written otherwise."""
    return [_spelled(text, rules) for text in _strs(values) if _NAME.fullmatch(text)]


def _spelled(text: str, rules: RuleSet) -> str:
    getter = "EVP_" + text.lower().replace("-", "_")
    named = [r.algorithm for r in rules.for_symbol(getter) if r.algorithm and not r.params]
    return named[0] if named else text.upper()


def openssl_nid(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """An OpenSSL NID -> its object's short name, spelled as `openssl_name` spells it
    (NID 672 is `SHA256` -> SHA-256)."""
    return [_spelled(NID_NAMES[n], rules) for n in _ints(values) if n in NID_NAMES]


_CURVE_BY_SHORT_NAME = {NID_NAMES[nid].lower(): name for nid, name in NID_CURVES.items()}


def _group(token: str) -> str:
    key = token.strip().lower()
    return GROUP_ALIASES.get(key) or _CURVE_BY_SHORT_NAME.get(key) or token.strip()


def openssl_curve_name(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return [_group(text) for text in _strs(values) if _NAME.fullmatch(text)]


def openssl_groups_list(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """`"X25519:prime256v1"` -> `X25519:P-256`: the whole list is one value, in its order; a
    group the tables do not know is kept as written."""
    out: list[Decoded] = []
    for text in _strs(values):
        groups = [_group(t) for t in text.split(":") if t.strip()]
        if groups:
            out.append(":".join(groups))
    return out


def openssl_cipher_list(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """An OpenSSL cipher string (or TLS 1.3 suite list): the IANA names of the suites it lists,
    as one value, when it lists only suites; otherwise the string itself -- `HIGH:!aNULL` is a
    selection OpenSSL's version decides, never expanded here."""
    out: list[Decoded] = []
    for text in _strs(values):
        parsed = parse_cipher_list(text)
        if parsed.explicit and not parsed.keywords and not parsed.unrecognized:
            names = [s.name for t in parsed.explicit if (s := lookup(t)) is not None]
            out.append(":".join(names))
        elif text.strip():
            out.append(text.strip())
    return out


def c_size(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A C key, tag, nonce, salt or output length. Only a positive one is a size: 0 is how C
    says "not given here" (`EVP_MAC_init(ctx, NULL, 0, params)` takes the key elsewhere), and
    a negative one is an error code or a flag."""
    return [n for n in map(as_c_int, _ints(values)) if n > 0]


def openssl_pss_saltlen(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A salt length in bytes, or one of the RSA_PSS_SALTLEN_* rules (-1: the digest's length).
    An `int`: -1 may arrive as 0xffffffff, and is still -1."""
    lengths = [as_c_int(n) for n in _ints(values)]
    return [n if n >= 0 else PSS_SALTLEN[n] for n in lengths if n >= 0 or n in PSS_SALTLEN]


# --- Windows (dossier 0021) -------------------------------------------------------------------


def mem_field(values: Sequence[Value], offset: int, size: int) -> list[int]:
    """The integer at `offset` (`size` bytes, little-endian) of the memory a pointer argument
    points to, from the constants the caller wrote there (CryptoFacts `mem`). Every byte must
    have been written, with one value; otherwise there is no value -- never a guess."""
    out = []
    for value in values:
        cells = value.get("mem")
        if not isinstance(cells, list):
            continue
        written: dict[int, set[int]] = {}
        for at, width, number in cells:
            for i in range(width):
                written.setdefault(at + i, set()).add((number >> (8 * i)) & 0xFF)
        found = [written.get(offset + i, set()) for i in range(size)]
        if all(len(byte) == 1 for byte in found):
            out.append(sum(next(iter(b)) << (8 * i) for i, b in enumerate(found)))
    return out


def _pointer_sizes(values: Sequence[Value]) -> list[int]:
    return [v["ptr"] for v in values if isinstance(v.get("ptr"), int)]  # type: ignore[misc]


def mem_u32(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return [n for n in mem_field(values, 0, 4) if n > 0]


def _strings_in(table: dict[str, str]) -> Callable[[Sequence[Value], RuleSet], list[Decoded]]:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        return [table[s] for s in _strs(values) if s in table]

    return decode


def capi_key_bits(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """CryptGenKey / CryptDeriveKey flags: the key size in bits is the upper 16 bits; 0 there is
    the provider's default, not a size."""
    return [n >> 16 for n in _ints(values) if 0 < n >> 16 < 0x10000]


def capi_mode_ptr(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return [CAPI_MODES[n] for n in mem_field(values, 0, 4) if n in CAPI_MODES]


def capi_alg_id_ptr(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return [ALG_IDS[n] for n in mem_field(values, 0, 4) if n in ALG_IDS]


def schannel_protocols(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A pointer to an SCHANNEL_CRED: the protocols `grbitEnabledProtocols` enables, as one
    value in version order; 0 is "system default". Read only when `dwVersion` says it is an
    SCHANNEL_CRED (an SCH_CREDENTIALS keeps its protocols behind a further pointer: not read)."""
    out: list[Decoded] = []
    for pointer in set(_pointer_sizes(values)):
        if mem_field(values, 0, 4) != [SCHANNEL_CRED_VERSION["SCHANNEL_CRED"]]:
            continue
        at = SCHANNEL_CRED_PROTOCOLS_AT.get(pointer)
        for bits in mem_field(values, at, 4) if at is not None else []:
            if bits == 0:
                out.append("system default")
                continue
            names = [name for bit, name in sorted(SCHANNEL_PROTOCOLS.items()) if bits & bit]
            if names and not bits & ~sum(SCHANNEL_PROTOCOLS):
                out.append(", ".join(dict.fromkeys(names)))
    return out


DECODE: dict[str, Callable[[Sequence[Value], RuleSet], list[Decoded]]] = {
    "int": _as_ints,
    "slice_len": _slice_len,
    "kib_bytes": _kib_bytes,
    "pow2": _pow2,
    "jwt_algorithm": _jwt_part(0),
    "jwt_hash": _jwt_part(1),
    "jwt_padding": _jwt_part(2),
    "jwt_curve": _jwt_part(3),
    "crypto_hash": _table(CRYPTO_HASH),
    "hash_func": hash_func,
    "curve_value": curve_value,
    "tls_curve_ids": _table(TLS_GROUPS),
    "tls_version": _table(TLS_VERSIONS),
    "tls_cipher_suites": _table(TLS_CIPHER_SUITES),
    "c_size": c_size,
    "algorithm_func": algorithm_func,
    "openssl_nid": openssl_nid,
    "openssl_nid_curve": _table(NID_CURVES),
    "openssl_pkey_id": _table(PKEY_IDS),
    "openssl_rsa_padding": _table(RSA_PADDINGS),
    "openssl_pss_saltlen": openssl_pss_saltlen,
    # 0 is OpenSSL's "no bound": the lowest / highest version the library supports
    "openssl_tls_version": _table({0: "library default", **C_TLS_VERSIONS}),
    "openssl_name": openssl_name,
    "openssl_curve_name": openssl_curve_name,
    "openssl_cipher_list": openssl_cipher_list,
    "openssl_groups_list": openssl_groups_list,
    "mem_u32": mem_u32,
    "cng_algorithm": _strings_in(CNG_ALGORITHMS),
    "cng_curve": _strings_in(CNG_CURVES),
    "cng_chaining_mode": _strings_in(CNG_CHAINING_MODES),
    "cng_curve_name": _strings_in(CNG_CURVE_NAMES),
    "cng_blob": _strings_in(CNG_BLOBS),
    "capi_alg_id": _table(ALG_IDS),
    "capi_key_bits": capi_key_bits,
    "capi_mode_ptr": capi_mode_ptr,
    "capi_alg_id_ptr": capi_alg_id_ptr,
    "schannel_protocols": schannel_protocols,
    **JVM_DECODERS,  # JCA / JSSE / Android names (params/jvm_decode.py, dossier 0023)
    **DOTNET_DECODERS,  # .NET enums and property names (params/dotnet_decode.py, dossier 0023)
    **PYTHON_DECODERS,  # Python constants, objects and names (params/python_decode.py, 0024)
    **S2N_DECODERS,  # s2n-tls security policies (params/s2n_decode.py, dossier 0029)
    **JS_DECODERS,  # Node / WebCrypto names (params/js_decode.py, dossier 0034)
    **PHP_DECODERS,  # PHP constants (params/php_decode.py, dossier 0034)
    **RUBY_DECODERS,  # Ruby digests, TLS versions, paddings (params/ruby_decode.py, 0034)
    **BOTAN_DECODERS,  # Botan algorithm names (params/botan_decode.py, dossier 0031)
    **QT_DECODERS,  # Qt enum numbers (params/qt_decode.py, dossier 0031)
}


def decode(decoder: str, values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """Distinct decoded values, in first-seen order."""
    function = DECODE.get(decoder)
    if function is None:  # mbedTLS / PSA decoders, `name:family` (dossier 0022)
        from cbom_binary_scanner._internal.params.mbedtls_decode import decoder as mbedtls

        function = mbedtls(decoder)
        if function is None:  # liboqs identifier decoders (dossier 0025)
            from cbom_binary_scanner._internal.params.liboqs_decode import decoder as liboqs

            function = liboqs(decoder)
        if function is None:  # NSS decoders (dossier 0030)
            from cbom_binary_scanner._internal.params.nss_decode import decoder as nss

            function = nss(decoder)
        if function is None:  # libsodium / libargon2 decoders (dossier 0026)
            from cbom_binary_scanner._internal.params.sodium_decode import decoder as sodium

            function = sodium(decoder)
        if function is None:
            raise KeyError(decoder)
    return list(dict.fromkeys(function(values, rules)))
