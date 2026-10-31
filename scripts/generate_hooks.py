"""Generate `x1/hooks_generated.py`, the M6 dynamic-analysis hook table (Phase F0).

Roles:
- Upstream decides whether a symbol exists and how it is spelled. Every
  hook, resolver and probe is checked against a vendored export list; a
  missing symbol fails generation.
- This file decides relevance (which ~15 of ~4,800 exports matter), each
  entry with a reason.

Sources:
- OpenSSL `util/libssl.num` + `libcrypto.num`: export lists and tags.
  `DEPRECATEDIN_3_0` becomes `HookDef.deprecated_upstream` (still hooked).
- windows-rs Win32 Cryptography bindings: CNG functions with their DLL
  (`link!("bcrypt.dll" ...)`), and the `BCRYPT_*_ALGORITHM` strings.
- Apple CommonCrypto headers: functions and the `CCAlgorithm`,
  `CCHmacAlgorithm`, `CCPseudoRandomAlgorithm` enums. Implicit values are
  counted like a compiler (`kCCHmacAlgSHA224` = 5).
- Conscrypt `OpenSSLProvider`: JCA engine classes from `put("<Engine>.<Algorithm>", ...)`.

    python scripts/generate_hooks.py            # regenerate
    python scripts/generate_hooks.py --check    # fail if the file is stale
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_ROOT = REPO_ROOT / "vendor"
OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "hooks_generated.py"


@dataclass(frozen=True)
class _HookSpec:
    """One relevance decision. `why` is required and becomes the hook's `note`."""

    symbol: str
    library: str
    operation: str
    identity_source: str
    why: str
    owner: str | None = None
    argument_index: int | None = None
    resolver_symbols: tuple[str, ...] = ()
    algorithm_from_symbol: str | None = None
    enum_table: str | None = None
    operation_argument_index: int | None = None
    operation_by_argument_value: tuple[tuple[int, str], ...] = ()
    context_argument_index: int | None = None


@dataclass(frozen=True)
class _ProbeSpec:
    symbol: str
    library: str
    source: str
    argument_index: int
    handle_argument_index: int
    binds: str
    why: str
    owner: str | None = None


# --- OpenSSL -----------------------------------------------------------------
# Identity is resolved by asking the library, never by inferring: a cipher's
# NID via `EVP_CIPHER_get_nid` then `OBJ_nid2sn`, a digest's name via
# `EVP_MD_get0_name`, a negotiated suite via `SSL_CIPHER_get_name`. In Frida
# these are called directly with `NativeFunction`, which is what lets this
# collector report the negotiated cipher suite the eCapture keylog path
# cannot (see collectors/ebpf_native.py's docstring).
_OPENSSL_HOOKS: tuple[_HookSpec, ...] = (
    _HookSpec(
        symbol="EVP_EncryptInit_ex",
        library="openssl",
        operation="encrypt",
        identity_source="nid-lookup",
        argument_index=1,
        resolver_symbols=("EVP_CIPHER_get_nid", "OBJ_nid2sn"),
        why="the symmetric-encryption entry point nearly all OpenSSL software funnels through",
    ),
    _HookSpec(
        symbol="EVP_DecryptInit_ex",
        library="openssl",
        operation="decrypt",
        identity_source="nid-lookup",
        argument_index=1,
        resolver_symbols=("EVP_CIPHER_get_nid", "OBJ_nid2sn"),
        why="the decrypt counterpart; a separate symbol, so the direction is not a guess",
    ),
    _HookSpec(
        symbol="EVP_DigestInit_ex",
        library="openssl",
        operation="hash",
        identity_source="nid-lookup",
        argument_index=1,
        context_argument_index=0,
        resolver_symbols=("EVP_MD_get0_name",),
        why="hashing entry point; EVP_MD_get0_name returns the name directly, no NID round "
        "trip. EVP_DigestInit_ex(ctx, NULL, impl) is a documented re-initialisation that "
        "reuses the digest already bound to ctx, so the context carries the name across "
        "calls that do not repeat it",
    ),
    _HookSpec(
        symbol="EVP_DigestSignInit",
        library="openssl",
        operation="sign",
        identity_source="nid-lookup",
        argument_index=4,
        resolver_symbols=("EVP_PKEY_get_base_id", "OBJ_nid2sn", "EVP_PKEY_get_bits"),
        why="signing entry point; the EVP_PKEY argument carries both algorithm and key size",
    ),
    _HookSpec(
        symbol="EVP_DigestVerifyInit",
        library="openssl",
        operation="verify",
        identity_source="nid-lookup",
        argument_index=4,
        resolver_symbols=("EVP_PKEY_get_base_id", "OBJ_nid2sn", "EVP_PKEY_get_bits"),
        why="verification entry point, paired with EVP_DigestSignInit",
    ),
    _HookSpec(
        symbol="EVP_PKEY_keygen",
        library="openssl",
        operation="key-generation",
        identity_source="pkey-out-parameter",
        argument_index=1,
        resolver_symbols=("EVP_PKEY_get_base_id", "OBJ_nid2sn", "EVP_PKEY_get_bits"),
        why="the PQC-critical hook: what key is being generated now decides migration "
        "urgency. Argument 1 is an EVP_PKEY** the call writes through, so the key only "
        "exists once it returns",
    ),
    _HookSpec(
        symbol="EVP_PKEY_CTX_new_id",
        library="openssl",
        operation="key-generation",
        identity_source="nid-lookup",
        argument_index=0,
        resolver_symbols=("OBJ_nid2sn",),
        why="names the algorithm as a NID before any key exists — the earliest identity available",
    ),
    _HookSpec(
        symbol="EC_KEY_new_by_curve_name",
        library="openssl",
        operation="key-generation",
        identity_source="curve-nid-argument",
        argument_index=0,
        resolver_symbols=("OBJ_nid2sn",),
        why="the curve itself is the finding; its NID is argument 0",
    ),
    _HookSpec(
        symbol="RSA_generate_key_ex",
        library="openssl",
        operation="key-generation",
        identity_source="symbol-name",
        algorithm_from_symbol="RSA",
        why="names RSA in the symbol; argument 1 is the modulus size in bits",
    ),
    _HookSpec(
        symbol="ECDH_compute_key",
        library="openssl",
        operation="key-agreement",
        identity_source="symbol-name",
        algorithm_from_symbol="ECDH",
        why="ECDH key agreement — quantum-broken, and invisible to static analysis "
        "when the curve comes from configuration",
    ),
    _HookSpec(
        symbol="EVP_PKEY_derive",
        library="openssl",
        operation="key-agreement",
        identity_source="pkey-context-argument",
        argument_index=0,
        resolver_symbols=("EVP_PKEY_CTX_get0_pkey", "EVP_PKEY_get_base_id", "OBJ_nid2sn"),
        why="the modern key-agreement path, covering X25519 and DH as well as ECDH. "
        "Argument 0 is an EVP_PKEY_CTX, so the key is reached through "
        "EVP_PKEY_CTX_get0_pkey rather than read directly",
    ),
    _HookSpec(
        symbol="ECDSA_do_sign",
        library="openssl",
        operation="sign",
        identity_source="symbol-name",
        algorithm_from_symbol="ECDSA",
        why="the low-level ECDSA signing path, still reached directly by older software",
    ),
    _HookSpec(
        symbol="HMAC_Init_ex",
        library="openssl",
        operation="mac",
        identity_source="nid-lookup",
        argument_index=3,
        context_argument_index=0,
        resolver_symbols=("EVP_MD_get0_name",),
        why="MAC construction; the EVP_MD argument names the underlying digest. Passing NULL "
        "for it is documented as 'reuse the digest bound to this ctx', and OpenSSL's own "
        "re-init path does so on every call after the first — measured at 10,448 of 12,407 "
        "calls in one openssl-speed run, every one of which reported no algorithm before "
        "the ctx binding existed",
    ),
    _HookSpec(
        symbol="PKCS5_PBKDF2_HMAC",
        library="openssl",
        operation="kdf",
        identity_source="nid-lookup",
        argument_index=5,
        resolver_symbols=("EVP_MD_get0_name",),
        why="password-based KDF; iteration count (argument 4) is a runtime-only fact",
    ),
    _HookSpec(
        symbol="SSL_do_handshake",
        library="openssl",
        operation="tls-handshake",
        identity_source="return-string",
        resolver_symbols=("SSL_get_version", "SSL_get_current_cipher", "SSL_CIPHER_get_name"),
        why="the negotiated parameters exist only after this returns — the one finding that "
        "genuinely cannot be reached statically, and the cipher suite eCapture keylog "
        "mode cannot report",
    ),
    _HookSpec(
        symbol="SSL_CTX_use_PrivateKey_file",
        library="openssl",
        operation="certificate-key-loading",
        identity_source="unresolved",
        why="which key file a server actually loads; the path is metadata and the key "
        "bytes are never read",
    ),
    _HookSpec(
        symbol="SSL_CTX_use_certificate_chain_file",
        library="openssl",
        operation="certificate-key-loading",
        identity_source="unresolved",
        why="the certificate chain a server presents, as loaded rather than as configured",
    ),
)

# --- Windows CNG -------------------------------------------------------------
# Every operational hook receives a *handle*, not a name. The name was a
# string argument to `BCryptOpenAlgorithmProvider` some calls earlier, which
# is why that function is an identity probe rather than a hook.
_CNG_HOOKS: tuple[_HookSpec, ...] = (
    _HookSpec(
        symbol="BCryptEncrypt",
        library="cng",
        operation="encrypt",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="CNG symmetric encryption; argument 0 is the key handle",
    ),
    _HookSpec(
        symbol="BCryptDecrypt",
        library="cng",
        operation="decrypt",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="CNG symmetric decryption; argument 0 is the key handle",
    ),
    _HookSpec(
        symbol="BCryptSignHash",
        library="cng",
        operation="sign",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="CNG signing; argument 0 is the key handle",
    ),
    _HookSpec(
        symbol="BCryptVerifySignature",
        library="cng",
        operation="verify",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="CNG verification; argument 0 is the key handle",
    ),
    _HookSpec(
        symbol="BCryptGenerateKeyPair",
        library="cng",
        operation="key-generation",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="the PQC-critical CNG hook; argument 0 is the algorithm handle and "
        "argument 2 the key length in bits",
    ),
    _HookSpec(
        symbol="BCryptGenerateSymmetricKey",
        library="cng",
        operation="key-generation",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="symmetric key creation; argument 0 is the algorithm handle",
    ),
    _HookSpec(
        symbol="BCryptCreateHash",
        library="cng",
        operation="hash",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="CNG hashing and HMAC construction; argument 0 is the algorithm handle",
    ),
    _HookSpec(
        symbol="BCryptSecretAgreement",
        library="cng",
        operation="key-agreement",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="CNG key agreement - the ECDH path on Windows; argument 0 is the private key handle",
    ),
    _HookSpec(
        symbol="BCryptDeriveKeyPBKDF2",
        library="cng",
        operation="kdf",
        identity_source="handle-lookup",
        argument_index=0,
        resolver_symbols=("BCryptOpenAlgorithmProvider",),
        why="password-based KDF with a runtime-only iteration count; argument 0 is the PRF handle",
    ),
)

# --- macOS CommonCrypto ------------------------------------------------------
# Two identity shapes. The symmetric and MAC/KDF entry points take the
# algorithm as an integer from one of the library's enumerations, resolved
# through the generated table `enum_table` names. The per-digest entry points
# name their algorithm in the symbol itself, which needs no table at all.
_COMMONCRYPTO_HOOKS: tuple[_HookSpec, ...] = (
    _HookSpec(
        symbol="CCCrypt",
        library="commoncrypto",
        operation="encrypt",
        identity_source="enum-argument",
        argument_index=1,
        enum_table="cipher",
        operation_argument_index=0,
        operation_by_argument_value=((0, "encrypt"), (1, "decrypt")),
        why="the one-shot symmetric entry point; argument 1 is a CCAlgorithm and "
        "argument 0 is kCCEncrypt/kCCDecrypt, so neither the algorithm nor the "
        "direction is guessed",
    ),
    _HookSpec(
        symbol="CCCryptorCreate",
        library="commoncrypto",
        operation="encrypt",
        identity_source="enum-argument",
        argument_index=1,
        enum_table="cipher",
        operation_argument_index=0,
        operation_by_argument_value=((0, "encrypt"), (1, "decrypt")),
        why="the streaming symmetric entry point, same argument layout as CCCrypt",
    ),
    _HookSpec(
        symbol="CCCryptorCreateWithMode",
        library="commoncrypto",
        operation="encrypt",
        identity_source="enum-argument",
        # Argument 2, not 3: the parameter list is (op, mode, alg, padding,
        # ...). Reading 3 gives `padding`, which for a caller passing 0 is a
        # valid CCAlgorithm value and resolves to "AES128" — a confidently
        # wrong algorithm rather than none. Caught by a ground-truth run
        # that expected Blowfish and got AES128 with no other symptom.
        argument_index=2,
        enum_table="cipher",
        operation_argument_index=0,
        operation_by_argument_value=((0, "encrypt"), (1, "decrypt")),
        why="the mode-explicit constructor: argument 3 is the CCAlgorithm, argument 1 "
        "the mode - reached by anything using CTR or XTS",
    ),
    _HookSpec(
        symbol="CCHmacInit",
        library="commoncrypto",
        operation="mac",
        identity_source="enum-argument",
        argument_index=1,
        enum_table="hmac",
        why="HMAC construction; argument 1 is a CCHmacAlgorithm naming the digest",
    ),
    _HookSpec(
        symbol="CCKeyDerivationPBKDF",
        library="commoncrypto",
        operation="kdf",
        identity_source="enum-argument",
        argument_index=5,
        enum_table="prf",
        why="password-based KDF; argument 5 is the CCPseudoRandomAlgorithm and argument "
        "6 the iteration count, a runtime-only fact",
    ),
)

# The per-digest entry points. `CC_SHA256_Init` names its own algorithm, so
# these need no enumeration — and they are worth hooking separately because
# software reaching for a digest directly never goes near `CCCrypt`.
_COMMONCRYPTO_DIGEST_HOOKS: tuple[_HookSpec, ...] = tuple(
    _HookSpec(
        symbol=f"CC_{name}_Init",
        library="commoncrypto",
        operation="hash",
        identity_source="symbol-name",
        algorithm_from_symbol=name,
        why=f"{name} hashing; the symbol names the algorithm, so no table is involved",
    )
    for name in ("MD2", "MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512")
)

# --- JCA (JVM and Android) ---------------------------------------------------
# The vendored document proves each *engine class* exists. Package and method
# names are relevance decisions made here, marked as such in the generated
# file, because that document does not publish them.
#
# `getInstance` is an identity probe rather than a hook wherever the engine's
# operation is not fixed by the class: it is the call that reveals an
# algorithm name recovered from an encrypted string or built by reflection
# (dynamic-exclusive capability 4), and `init`/`initSign`/`initVerify` is
# where the direction becomes known.
_JCA_HOOKS: tuple[_HookSpec, ...] = (
    _HookSpec(
        symbol="init",
        owner="javax.crypto.Cipher",
        library="jca",
        operation="encrypt",
        identity_source="argument-string",
        argument_index=0,
        resolver_symbols=("getInstance",),
        operation_argument_index=0,
        operation_by_argument_value=(
            (1, "encrypt"),
            (2, "decrypt"),
            (3, "encrypt"),
            (4, "decrypt"),
        ),
        why="opmode 1/2 are ENCRYPT_MODE/DECRYPT_MODE; 3/4 are WRAP/UNWRAP, which "
        "encrypt and decrypt a key",
    ),
    _HookSpec(
        symbol="initSign",
        owner="java.security.Signature",
        library="jca",
        operation="sign",
        identity_source="argument-string",
        argument_index=0,
        resolver_symbols=("getInstance",),
        why="a distinct method from initVerify, so signing and verification are never conflated",
    ),
    _HookSpec(
        symbol="initVerify",
        owner="java.security.Signature",
        library="jca",
        operation="verify",
        identity_source="argument-string",
        argument_index=0,
        resolver_symbols=("getInstance",),
        why="the verification counterpart of initSign",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="java.security.MessageDigest",
        library="jca",
        operation="hash",
        identity_source="argument-string",
        argument_index=0,
        why="the engine's operation is fixed by the class, so getInstance alone is a "
        "complete observation",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="javax.crypto.Mac",
        library="jca",
        operation="mac",
        identity_source="argument-string",
        argument_index=0,
        why="MAC engine; algorithm name is argument 0",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="javax.crypto.KeyGenerator",
        library="jca",
        operation="key-generation",
        identity_source="argument-string",
        argument_index=0,
        why="symmetric key generation",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="java.security.KeyPairGenerator",
        library="jca",
        operation="key-generation",
        identity_source="argument-string",
        argument_index=0,
        why="the PQC-critical JVM hook: asymmetric key generation",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="javax.crypto.KeyAgreement",
        library="jca",
        operation="key-agreement",
        identity_source="argument-string",
        argument_index=0,
        why="ECDH/DH key agreement on the JVM",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="javax.crypto.SecretKeyFactory",
        library="jca",
        operation="kdf",
        identity_source="argument-string",
        argument_index=0,
        why="where PBKDF2 is reached on the JVM",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="java.security.KeyFactory",
        library="jca",
        operation="certificate-key-loading",
        identity_source="argument-string",
        argument_index=0,
        why="key material loaded from an encoding rather than generated",
    ),
    _HookSpec(
        symbol="getInstance",
        owner="javax.net.ssl.SSLContext",
        library="jca",
        operation="tls-handshake",
        identity_source="argument-string",
        argument_index=0,
        why="the requested protocol version, as asked for rather than as configured",
    ),
)

HOOK_SPECS: tuple[_HookSpec, ...] = (
    *_OPENSSL_HOOKS,
    *_CNG_HOOKS,
    *_COMMONCRYPTO_HOOKS,
    *_COMMONCRYPTO_DIGEST_HOOKS,
    *_JCA_HOOKS,
)

PROBE_SPECS: tuple[_ProbeSpec, ...] = (
    _ProbeSpec(
        symbol="BCryptOpenAlgorithmProvider",
        library="cng",
        source="argument-string",
        argument_index=1,
        handle_argument_index=0,
        binds="algorithm-handle",
        why="the only place a CNG algorithm appears as a name; every later BCrypt call "
        "carries a handle derived from it",
    ),
    _ProbeSpec(
        symbol="BCryptGenerateSymmetricKey",
        library="cng",
        source="handle-lookup",
        argument_index=0,
        handle_argument_index=1,
        binds="key-handle",
        why="carries the algorithm's name from its handle onto the key handle, which is "
        "all BCryptEncrypt ever sees",
    ),
    _ProbeSpec(
        symbol="BCryptGenerateKeyPair",
        library="cng",
        source="handle-lookup",
        argument_index=0,
        handle_argument_index=1,
        binds="key-handle",
        why="the asymmetric half of the same rebind, reaching BCryptSignHash",
    ),
    _ProbeSpec(
        symbol="BCryptCreateHash",
        library="cng",
        source="handle-lookup",
        argument_index=0,
        handle_argument_index=1,
        binds="hash-handle",
        why="binds the digest name onto the hash handle BCryptHashData will carry",
    ),
    _ProbeSpec(
        symbol="getInstance",
        owner="javax.crypto.Cipher",
        library="jca",
        source="argument-string",
        argument_index=0,
        handle_argument_index=0,
        binds="cipher-instance",
        why="reveals a transformation string that may have been decrypted or assembled "
        "moments earlier; Cipher.init then says which direction it is used in",
    ),
    _ProbeSpec(
        symbol="getInstance",
        owner="java.security.Signature",
        library="jca",
        source="argument-string",
        argument_index=0,
        handle_argument_index=0,
        binds="signature-instance",
        why="names the signature algorithm; initSign/initVerify says which operation follows",
    ),
)


def latest_snapshot(source: str) -> Path:
    root = VENDOR_ROOT / source
    if not root.is_dir():
        msg = f"no vendored snapshot for {source}; run scripts/vendor_fetch.py"
        raise SystemExit(msg)
    dated = sorted(p for p in root.iterdir() if p.is_dir())
    if not dated:
        msg = f"no dated snapshot under {root}"
        raise SystemExit(msg)
    return dated[-1]


def parse_openssl_num(text: str) -> dict[str, tuple[str, ...]]:
    """Parse `<symbol> <ordinal> <version> EXIST::FUNCTION:<tags>` lines into symbol -> tags."""
    symbols: dict[str, tuple[str, ...]] = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or not fields[3].startswith("EXIST"):
            continue
        _, _, tail = fields[3].partition("FUNCTION:")
        symbols[fields[0]] = tuple(tag for tag in tail.split(",") if tag)
    return symbols


_CNG_LINK_RE = re.compile(r'link\s*!\s*\(\s*"([bn]crypt\.dll)"\s*"system"\s*fn\s+([A-Za-z0-9_]+)')


def parse_cng_exports(text: str) -> set[str]:
    """CNG exports from `link!("bcrypt.dll" "system" fn BCryptEncrypt (...))` declarations.

    Only symbols Microsoft's metadata says the DLL exports count."""
    return {symbol for _, symbol in _CNG_LINK_RE.findall(text)}


_C_FUNCTION_RE = re.compile(r"\b(CC[A-Za-z0-9_]*)\s*\(")


def parse_c_declarations(texts: list[str]) -> set[str]:
    """Every `CC*` identifier followed by an argument list.

    A loose existence check, not a C parser. It cannot add hooks; only the spec table does.
    """
    names: set[str] = set()
    for text in texts:
        names.update(_C_FUNCTION_RE.findall(text))
    return names


_ENUM_BLOCK_RE = re.compile(r"enum\s*\{(.*?)\}\s*;", re.DOTALL)
_ENUM_MEMBER_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*([^,]+?))?\s*,?\s*$")


def parse_c_enum(text: str, prefix: str) -> list[tuple[str, int]]:
    """Members of the C enum whose names start with `prefix`.

    Implicit values are counted from the last explicit one, like a compiler
    (`kCCHmacAlgSHA224` = 5, after SHA512). Only decimal or hex literals count
    as explicit; other expressions are skipped.
    """
    for block in _ENUM_BLOCK_RE.findall(text):
        members: list[tuple[str, int]] = []
        counter = 0
        matched_prefix = False
        for raw in block.splitlines():
            line = raw.split("//", 1)[0].split("/*", 1)[0]
            if not line.strip():
                continue
            match = _ENUM_MEMBER_RE.match(line)
            if match is None:
                continue
            name, explicit = match.group(1), match.group(2)
            if explicit is not None:
                literal = explicit.strip()
                try:
                    counter = int(literal, 0)
                except ValueError:
                    continue  # an expression, not a literal — skip, never guess
            if name.startswith(prefix):
                matched_prefix = True
                members.append((name, counter))
            counter += 1
        if matched_prefix:
            return members
    return []


def enum_identifiers(text: str, prefix: str) -> list[tuple[str, int, str]]:
    """`(constant, value, name)` with the enum prefix stripped from `name`."""
    return [(name, value, name[len(prefix) :]) for name, value in parse_c_enum(text, prefix)]


_JCA_ENGINE_RE = re.compile(r'put[A-Za-z]*\(\s*"([A-Za-z]+)\.')


def parse_jca_engines(java_source: str) -> set[str]:
    """JCA engine names (lower-cased) from Conscrypt's `put*("<Engine>.<Algorithm>", ...)` calls.

    Matched on the `put*` helpers only, not on any dotted string.
    """
    return {engine.lower() for engine in _JCA_ENGINE_RE.findall(java_source)}


def verify(
    openssl: dict[str, tuple[str, ...]],
    cng: set[str],
    commoncrypto: set[str],
    jca_engines: set[str],
) -> list[str]:
    """Relevance decisions upstream no longer supports. Non-empty means nothing is written."""
    problems: list[str] = []

    def check_native(symbol: str, library: str, context: str) -> None:
        if library == "openssl" and symbol not in openssl:
            problems.append(f"{context}: {symbol!r} is not exported by libssl/libcrypto")
        elif library == "cng" and symbol not in cng:
            problems.append(f"{context}: {symbol!r} is not exported by bcrypt.dll/ncrypt.dll")
        elif library == "commoncrypto" and symbol not in commoncrypto:
            problems.append(f"{context}: {symbol!r} is not declared in the CommonCrypto headers")

    for spec in HOOK_SPECS:
        context = f"hook {spec.owner}.{spec.symbol}" if spec.owner else f"hook {spec.symbol}"
        if spec.library == "jca":
            engine = spec.owner.rsplit(".", 1)[-1].lower() if spec.owner else ""
            if engine not in jca_engines:
                problems.append(f"{context}: {engine!r} is not a JCA engine class upstream lists")
            continue
        check_native(spec.symbol, spec.library, context)
        for resolver in spec.resolver_symbols:
            check_native(resolver, spec.library, f"{context} resolver")

    for probe in PROBE_SPECS:
        context = f"probe {probe.owner}.{probe.symbol}" if probe.owner else f"probe {probe.symbol}"
        if probe.library != "jca":
            check_native(probe.symbol, probe.library, context)
    return problems


_ALGORITHM_CONSTANT_RE = re.compile(
    r'pub const (BCRYPT_[A-Z0-9_]+_ALGORITHM)\s*:[^=\n]+=[^\n]*?w!\("([^"]+)"\)'
)


def parse_cng_algorithm_identifiers(header: str) -> list[tuple[str, str]]:
    """CNG algorithm-identifier constants and their string values."""
    return sorted(set(_ALGORITHM_CONSTANT_RE.findall(header)))


def _enum_member(value: str) -> str:
    return value.upper().replace("-", "_")


# `ruff format` never splits a string literal, so a long `note=` would emit a
# file that fails the project's own line-length check. Wrapping here — at
# generation time, into implicit concatenation — is what keeps the generator
# and the formatter at a fixed point.
_NOTE_WIDTH = 84


def _render_note(text: str, indent: str) -> list[str]:
    if len(f'{indent}note="{text}",') <= 100:
        return [f"{indent}note={text!r},"]
    lines = [f"{indent}note=("]
    chunk = ""
    for word in text.split(" "):
        candidate = f"{chunk} {word}" if chunk else word
        if len(candidate) > _NOTE_WIDTH and chunk:
            lines.append(f"{indent}    {chunk + ' '!r}")
            chunk = word
        else:
            chunk = candidate
    if chunk:
        lines.append(f"{indent}    {chunk!r}")
    lines.append(f"{indent}),")
    return lines


def _render_identity(spec: _HookSpec) -> str:
    parts = [f"source=IdentitySource.{_enum_member(spec.identity_source)}"]
    if spec.argument_index is not None:
        parts.append(f"argument_index={spec.argument_index}")
    if spec.resolver_symbols:
        rendered = ", ".join(repr(symbol) for symbol in spec.resolver_symbols)
        parts.append(f"resolver_symbols=({rendered},)")
    return f"IdentityPlan({', '.join(parts)})"


def _render_hook(spec: _HookSpec, openssl: dict[str, tuple[str, ...]]) -> str:
    deprecated = spec.library == "openssl" and "DEPRECATEDIN_3_0" in openssl.get(spec.symbol, ())
    lines = [
        "    HookDef(",
        f"        symbol={spec.symbol!r},",
        f"        library=HookLibrary.{spec.library.upper()},",
        f"        operation=HookOperation.{_enum_member(spec.operation)},",
        f"        identity={_render_identity(spec)},",
    ]
    if spec.owner is not None:
        lines.append(f"        owner={spec.owner!r},")
    if spec.algorithm_from_symbol is not None:
        lines.append(f"        algorithm_from_symbol={spec.algorithm_from_symbol!r},")
    if spec.enum_table is not None:
        lines.append(f"        enum_table={spec.enum_table!r},")
    if deprecated:
        lines.append("        deprecated_upstream=True,")
    if spec.context_argument_index is not None:
        lines.append(f"        context_argument_index={spec.context_argument_index},")
    if spec.operation_argument_index is not None:
        lines.append(f"        operation_argument_index={spec.operation_argument_index},")
    if spec.operation_by_argument_value:
        rendered = ", ".join(
            f"({value}, HookOperation.{_enum_member(operation)})"
            for value, operation in spec.operation_by_argument_value
        )
        lines.append(f"        operation_by_argument_value=({rendered},),")
    lines.extend(_render_note(spec.why, "        "))
    lines.append("    ),")
    return "\n".join(lines)


def _render_probe(probe: _ProbeSpec) -> str:
    lines = [
        "    IdentityProbe(",
        f"        symbol={probe.symbol!r},",
        f"        library=HookLibrary.{probe.library.upper()},",
        f"        source=IdentitySource.{_enum_member(probe.source)},",
        f"        argument_index={probe.argument_index},",
        f"        handle_argument_index={probe.handle_argument_index},",
        f"        binds={probe.binds!r},",
    ]
    if probe.owner is not None:
        lines.append(f"        owner={probe.owner!r},")
    lines.extend(_render_note(probe.why, "        "))
    lines.append("    ),")
    return "\n".join(lines)


def render(
    openssl: dict[str, tuple[str, ...]],
    identifiers: list[tuple[str, str]],
    cc_enums: dict[str, list[tuple[str, int, str]]],
    snapshots: dict[str, str],
) -> str:
    libraries = len({spec.library for spec in HOOK_SPECS})
    lines = [
        '"""The M6 dynamic-analysis hook table — what to instrument, and how to',
        "resolve an algorithm identity once instrumented.",
        "",
        "GENERATED, do not edit by hand. Regenerate with",
        "`scripts/generate_hooks.py`; CI's `generated` job fails when the",
        "checked-in copy is stale.",
        "",
        "Every symbol here was verified present in a vendored upstream export list",
        "at generation time — see the generator's docstring for the split between",
        "upstream's authority (a symbol's existence and spelling) and this",
        "project's (which symbols are worth hooking at all).",
        "",
        "Sources (vendored snapshots, see each MANIFEST.toml):",
        *(f"- {name}: {path}" for name, path in sorted(snapshots.items())),
        "",
        f"{len(HOOK_SPECS)} hooks across {libraries} libraries, "
        f"{len(PROBE_SPECS)} identity probes, {len(identifiers)} CNG algorithm identifiers.",
        "",
        "JCA entries name a package and method that the upstream document does not",
        "publish — it proves the engine class exists, and the method is this",
        "project's own relevance decision. Native entries are upstream-verified in",
        "full, hooked symbol and resolvers alike.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from cbom_binary_scanner._internal.x1.schema import (",
        "    AlgorithmIdentifier,",
        "    EnumIdentifier,",
        "    HookDef,",
        "    HookLibrary,",
        "    HookOperation,",
        "    IdentityPlan,",
        "    IdentityProbe,",
        "    IdentitySource,",
        ")",
        "",
        "HOOKS: tuple[HookDef, ...] = (",
        *(_render_hook(spec, openssl) for spec in HOOK_SPECS),
        ")",
        "",
        "IDENTITY_PROBES: tuple[IdentityProbe, ...] = (",
        *(_render_probe(probe) for probe in PROBE_SPECS),
        ")",
        "",
        "CNG_ALGORITHM_IDENTIFIERS: tuple[AlgorithmIdentifier, ...] = (",
        *(
            f"    AlgorithmIdentifier(constant={constant!r}, value={value!r}),"
            for constant, value in identifiers
        ),
        ")",
        "",
        "HOOKS_BY_LIBRARY: dict[HookLibrary, tuple[HookDef, ...]] = {",
        "    library: tuple(hook for hook in HOOKS if hook.library is library)",
        "    for library in HookLibrary",
        "}",
        "",
        "CNG_ALGORITHM_NAME_BY_CONSTANT: dict[str, str] = {",
        "    identifier.constant: identifier.value for identifier in CNG_ALGORITHM_IDENTIFIERS",
        "}",
        "",
        "# CommonCrypto passes its algorithm as a bare integer. These are the",
        "# library's own enumerations, read out of its headers — `HookDef.enum_table`",
        "# names which one a given hook's argument belongs to.",
        "COMMONCRYPTO_ENUMS: dict[str, tuple[EnumIdentifier, ...]] = {",
        *(
            line
            for table, members in sorted(cc_enums.items())
            for line in (
                f"    {table!r}: (",
                *(
                    f"        EnumIdentifier(constant={c!r}, value={v}, name={n!r}),"
                    for c, v, n in members
                ),
                "    ),",
            )
        ),
        "}",
        "",
        "COMMONCRYPTO_NAME_BY_VALUE: dict[str, dict[int, str]] = {",
        "    table: {entry.value: entry.name for entry in entries}",
        "    for table, entries in COMMONCRYPTO_ENUMS.items()",
        "}",
        "",
    ]
    return "\n".join(lines)


def ruff_format(source: str) -> str:
    """Format the output with ruff so the generator and formatter agree."""
    try:
        completed = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
            input=source.encode("utf-8"),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return source
    return completed.stdout.decode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the file is up to date")
    args = parser.parse_args(argv)

    openssl_dir = latest_snapshot("openssl-symbols")
    cng_dir = latest_snapshot("windows-cng-api")
    apple_dir = latest_snapshot("apple-commoncrypto")
    java_dir = latest_snapshot("conscrypt-jca-provider")

    openssl = parse_openssl_num(
        (openssl_dir / "libcrypto.num").read_text(encoding="utf-8", errors="replace")
    )
    openssl.update(
        parse_openssl_num(
            (openssl_dir / "libssl.num").read_text(encoding="utf-8", errors="replace")
        )
    )
    bindings = (cng_dir / "cryptography.rs").read_text(encoding="utf-8", errors="replace")
    cng = parse_cng_exports(bindings)
    apple_headers = {
        path.name: path.read_text(encoding="utf-8", errors="replace")
        for path in sorted(apple_dir.glob("*.h"))
    }
    commoncrypto = parse_c_declarations(list(apple_headers.values()))
    cc_enums = {
        "cipher": enum_identifiers(apple_headers["CommonCryptor.h"], "kCCAlgorithm"),
        "hmac": enum_identifiers(apple_headers["CommonHMAC.h"], "kCCHmacAlg"),
        "prf": enum_identifiers(apple_headers["CommonKeyDerivation.h"], "kCCPRFHmacAlg"),
    }
    for table, members in cc_enums.items():
        if not members:
            msg = f"the CommonCrypto {table} enumeration parsed empty — header layout changed"
            raise SystemExit(msg)

    jca_engines = parse_jca_engines(
        (java_dir / "OpenSSLProvider.java").read_text(encoding="utf-8", errors="replace")
    )

    problems = verify(openssl, cng, commoncrypto, jca_engines)
    if problems:
        print("hook table does not match the vendored upstream sources:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1

    identifiers = parse_cng_algorithm_identifiers(bindings)
    rendered = ruff_format(
        render(
            openssl,
            identifiers,
            cc_enums,
            {
                "openssl-symbols": str(openssl_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
                "windows-cng-api": str(cng_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
                "apple-commoncrypto": str(apple_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
                "conscrypt-jca-provider": str(java_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
            },
        )
    )

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date ({len(HOOK_SPECS)} hooks)")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(
        f"wrote {OUTPUT.relative_to(REPO_ROOT)}: {len(HOOK_SPECS)} hooks, "
        f"{len(PROBE_SPECS)} identity probes, {len(identifiers)} CNG algorithm identifiers"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
