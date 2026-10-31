"""Detection profile schema (architecture doc §13).

A profile names a canonical algorithm (`registry_ref`) and describes how it
looks in a compiled binary:
- `BigIntegerConstant`: a mathematical value (prime, coefficient, modulus),
  expanded by `materializer.py` into storage layouts.
- `FixedByteMarker`: a fixed byte sequence (e.g. PKCS#1 DigestInfo prefix,
  DER OID), matched as-is.

Every constant must cite its source in `sources` (see docs/x1-knowledge-base.md).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum


class QuantumRisk(IntEnum):
    """Coarse quantum risk level (architecture doc §12). An int, so comparisons use `<`."""

    BROKEN = 0  # RSA, DH, DSA, ECDSA, ECDH, X25519, Ed25519 — Shor's algorithm
    WEAKENED_LOW = 1
    WEAKENED = 2
    RESISTANT = 4
    RESISTANT_HIGH = 5


@dataclass(frozen=True)
class BigIntegerConstant:
    name: str
    value: int
    is_modulus: bool = False  # True for a field prime — needed for Montgomery-form variants


@dataclass(frozen=True)
class FixedByteMarker:
    name: str
    value: bytes


@dataclass(frozen=True)
class OidEntry:
    """One registered OID and its published names.

    From OpenSSL's `objects.txt` (Apache-2.0); `short_name` often appears
    literally in a binary's object table.
    """

    oid: str  # dotted decimal
    short_name: str | None
    long_name: str | None


@dataclass(frozen=True)
class AlgorithmVariant:
    """One naming pattern in a family and its primitive.

    E.g. `AES[-(128|192|256)][-(GCM|CCM)]` -> `ae`.

    From the CycloneDX Cryptography Registry."""

    pattern: str
    primitive: str | None


@dataclass(frozen=True)
class AlgorithmFamilyDef:
    """A registry algorithm family: name, standards and naming variants."""

    family: str
    standards: tuple[tuple[str, str], ...]  # (name, url)
    variants: tuple[AlgorithmVariant, ...]

    @property
    def primitives(self) -> tuple[str, ...]:
        seen = {v.primitive for v in self.variants if v.primitive is not None}
        return tuple(sorted(seen))


@dataclass(frozen=True)
class TlsCodePoint:
    """A TLS cipher-suite or group code point as registered by IANA.

    `recommended` is IANA's own column, kept as data.
    """

    value: str  # "0x13,0x01" for suites; a decimal string for groups
    name: str
    recommended: bool
    reference: str


class CurveScanTier(Enum):
    """How much of a standard curve is scanned by default.

    Scan cost is linear in patterns (~1.06 ms per pattern per 10 MiB). Scanning
    all 157 prime-field curves would add ~4,000 patterns (~16x slower N3b).
    So every curve is named (OIDs, CBOM output), but only a curated set is
    scanned by default. `EXTENDED` reflects cost, not confidence.
    """

    PRIMARY = "primary"  # scanned by N3b by default — curves real software deploys
    EXTENDED = "extended"  # parameters carried; scanned only when explicitly requested
    # Parameters are not plain integers (extension/tower fields carry
    # polynomial coefficient vectors), so there is nothing for the
    # materializer to expand — the curve is still named and OID-matched.
    IDENTITY_ONLY = "identity_only"


@dataclass(frozen=True)
class StandardCurve:
    """One distinct standard curve with all its names.

    Deduplicated by parameters: P-256, secp256r1 and prime256v1 are one curve.
    """

    name: str  # canonical name, chosen deterministically (see scripts/generate_curves.py)
    aliases: tuple[str, ...]
    categories: tuple[str, ...]  # standardisation bodies that publish it
    oids: tuple[str, ...]
    form: str  # Weierstrass | Montgomery | TwistedEdwards | Edwards
    field_type: str  # Prime | Binary | Extension | Tower
    field_bits: int | None
    parameters: tuple[BigIntegerConstant, ...]
    scan_tier: CurveScanTier
    source: str


@dataclass(frozen=True)
class DetectionProfile:
    registry_ref: str
    family: str
    quantum_risk: QuantumRisk
    symbols: tuple[str, ...]
    oids: tuple[str, ...]
    big_integer_constants: tuple[BigIntegerConstant, ...]
    fixed_byte_markers: tuple[FixedByteMarker, ...]
    sources: tuple[str, ...]
    component_of: tuple[str, ...] = ()
    """For a profile that identifies a building block several standard
    algorithms share — a compression function, a permutation, a block-function
    constant — the registry refs of those algorithms, per the standard that
    defines them. Found beside one of them, the block is evidence *for* it and
    folds into its asset (`correlator/components.py`); found alone, it stands
    as the coarser claim, which is all its markers can support."""


class HookLibrary(Enum):
    """Crypto implementation a hook belongs to; its upstream source defines the symbol spelling.

    Not a platform: OpenSSL runs everywhere, and a Windows process may use CNG and OpenSSL.
    """

    OPENSSL = "openssl"
    CNG = "cng"  # Windows Cryptography API: Next Generation (bcrypt/ncrypt)
    COMMONCRYPTO = "commoncrypto"  # macOS/iOS
    JCA = "jca"  # Java Cryptography Architecture — JVM and Android


class HookOperation(Enum):
    """What a hooked entry point does.

    Mirrors `dynamic.schema.Operation` without importing it (the knowledge base
    must not depend on a consumer). `dynamic/hooks.py` maps them; a test checks
    the mapping is complete.
    """

    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    SIGN = "sign"
    VERIFY = "verify"
    KEY_AGREEMENT = "key-agreement"
    KEY_GENERATION = "key-generation"
    HASH = "hash"
    MAC = "mac"
    KDF = "kdf"
    TLS_HANDSHAKE = "tls-handshake"
    CERTIFICATE_KEY_LOADING = "certificate-key-loading"


class IdentitySource(Enum):
    """How a hook learns which algorithm is in use: always by asking the library.

    `UNRESOLVED` hooks report no algorithm.
    """

    ARGUMENT_STRING = "argument-string"  # JCA getInstance(String), CNG pszAlgId
    RETURN_STRING = "return-string"  # SSL_get_version, SSL_CIPHER_get_name
    NID_LOOKUP = "nid-lookup"  # EVP_CIPHER_get_nid -> OBJ_nid2sn
    CURVE_NID_ARGUMENT = "curve-nid-argument"  # EC_KEY_new_by_curve_name(nid)
    SYMBOL_NAME = "symbol-name"  # RSA_generate_key_ex names its own algorithm
    # The algorithm is a plain integer from one of the library's own
    # enumerations: `CCCrypt(op, alg, ...)` where `alg` 0 is AES-128, 1 is
    # DES, and so on. Resolved through a *generated* table read out of the
    # vendored header — the library's published mapping, never a hand-typed
    # one. `HookDef.enum_table` names which table.
    ENUM_ARGUMENT = "enum-argument"
    # The argument is an opaque handle the library issued earlier, whose
    # algorithm name was recorded then by an `IdentityProbe`. This is how
    # every CNG operation works: `BCryptEncrypt` receives a key handle and
    # nothing else, and the name was a string two calls back.
    HANDLE_LOOKUP = "handle-lookup"
    # The argument is an EVP_PKEY_CTX, not an EVP_PKEY. Distinguished because
    # the two are not interchangeable and treating one as the other
    # dereferences a wild pointer — measured, not theorised: it faulted on
    # every EVP_PKEY_derive call during this collector's first live run.
    PKEY_CONTEXT_ARGUMENT = "pkey-context-argument"
    # The key does not exist until the call returns: the argument is an
    # EVP_PKEY** the library writes through, so identity is resolved on the
    # way out rather than on the way in.
    PKEY_OUT_PARAMETER = "pkey-out-parameter"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class IdentityPlan:
    """Steps to resolve an algorithm name at a hook.

    - `resolver_symbols` are checked against the vendored export list at
      generation time.
    - `argument_index` refers to `resolver_symbols[0]` if set, otherwise to the
      hooked function (for CNG, the name is an argument of
      `BCryptOpenAlgorithmProvider`).
    """

    source: IdentitySource
    argument_index: int | None = None
    resolver_symbols: tuple[str, ...] = ()


@dataclass(frozen=True)
class HookDef:
    """One entry point to instrument.

    - `owner`: declaring type for managed code (`javax.crypto.Cipher`), `None` for native.
    - `deprecated_upstream`: recorded for the CBOM reader, not acted on
      (e.g. OpenSSL `DEPRECATEDIN_3_0` functions are still called).
    """

    symbol: str
    library: HookLibrary
    operation: HookOperation
    identity: IdentityPlan
    owner: str | None = None
    # Set only for `IdentitySource.SYMBOL_NAME`: the algorithm the symbol
    # itself names. Reading "RSA" out of `RSA_generate_key_ex` is reading the
    # library's own vocabulary, not inferring from context — but it is still
    # a decision, so it is recorded as data rather than parsed out of the
    # symbol at runtime by a rule that would eventually guess wrong.
    algorithm_from_symbol: str | None = None
    # For `IdentitySource.ENUM_ARGUMENT`: which generated enumeration maps
    # the argument's integer to a name. Named rather than assumed, because
    # one library has several — CommonCrypto's cipher, HMAC and PRF
    # enumerations all start at 0 or 1 and mean entirely different things.
    enum_table: str | None = None
    deprecated_upstream: bool = False
    # Set only where the symbol itself does not fix the operation:
    # CommonCrypto's `CCCrypt(op, ...)` and JCA's `Cipher.init(opmode, ...)`
    # both encrypt or decrypt depending on an argument. The collector reads
    # that argument and looks its value up in `operation_by_argument_value`,
    # falling back to `operation` for a value not listed — a hook that
    # guessed instead would report half its observations backwards.
    operation_argument_index: int | None = None
    operation_by_argument_value: tuple[tuple[int, HookOperation], ...] = ()
    # The argument carrying a long-lived context that the resolved algorithm
    # name belongs to — an `HMAC_CTX*` or an `EVP_MD_CTX*`.
    #
    # It exists because several OpenSSL init functions are *defined* to accept
    # a null algorithm meaning "reuse the one already bound to this context",
    # and their own re-initialisation paths do exactly that. Measured against
    # a real `openssl speed` run: only 1,959 of 12,407 `HMAC_Init_ex` calls
    # passed a digest; the other 10,448 passed NULL and could report no
    # algorithm at all.
    #
    # When set, a successfully resolved name is bound to this context, and a
    # call that resolves to nothing recovers the name from that binding
    # instead of reporting none. That is still the library's own answer,
    # recorded when the library gave it — not an inference from the previous
    # call, which the identity rule forbids.
    context_argument_index: int | None = None
    note: str = ""

    @property
    def qualified_name(self) -> str:
        return self.symbol if self.owner is None else f"{self.owner}.{self.symbol}"


@dataclass(frozen=True)
class AlgorithmIdentifier:
    """A named algorithm-identifier constant and its string, e.g. `BCRYPT_RSA_ALGORITHM` -> `"RSA"`.

    Windows CNG passes the algorithm as a string; this maps it to a known name.
    """

    constant: str
    value: str


@dataclass(frozen=True)
class IdentityProbe:
    """A function hooked only to learn an identity, never to report an event.

    CNG needs a chain: `BCryptEncrypt` gets a key handle, from
    `BCryptGenerateSymmetricKey`, which got an algorithm handle from
    `BCryptOpenAlgorithmProvider`, the only call that sees the name. A probe
    records one link: read a name and attach it to the handle being created.
    """

    symbol: str
    library: HookLibrary
    source: IdentitySource  # ARGUMENT_STRING for a name, HANDLE_LOOKUP for a rebind
    argument_index: int  # where the name (or the handle naming it) is read from
    handle_argument_index: int  # the out-parameter receiving the handle to bind
    binds: str  # what the bound handle is, e.g. "algorithm-handle"
    owner: str | None = None  # declaring type for managed runtimes, as on `HookDef`
    note: str = ""

    @property
    def qualified_name(self) -> str:
        return self.symbol if self.owner is None else f"{self.owner}.{self.symbol}"


@dataclass(frozen=True)
class EnumIdentifier:
    """One C enum member a library uses to name an algorithm.

    `value` is what the hook sees; `constant` is the header spelling; `name` is
    the algorithm. Generated, not transcribed: e.g. CommonCrypto's
    `kCCHmacAlgSHA224` is 5, after SHA512. Implicit values are counted as a compiler would.
    """

    constant: str
    value: int
    name: str


@dataclass(frozen=True)
class OidAttribution:
    """One scannable OID and what a match means.

    The compiled index (`x1/compiled.py`) is keyed by DER content bytes, which
    is what the scanner reads. `source` says where the entry came from: a
    profile, the curve database, or an `objects.txt` arc.
    """

    oid: str  # dotted decimal
    registry_ref: str
    source: str


@dataclass(frozen=True)
class CipherSuite:
    """One TLS cipher suite decomposed into its algorithms.

    IANA and CycloneDX do not publish the decomposition.
    `key_exchange` and `authentication` are `None` for TLS 1.3 suites (negotiated separately).
    `openssl_name` and `gnutls_name` are the spellings found in config files.
    """

    name: str  # the IANA name
    code_point: str  # "0x13,0x05"
    openssl_name: str | None
    gnutls_name: str | None
    key_exchange: str | None
    authentication: str | None
    encryption: str | None
    hash: str | None
    security: str | None  # the upstream table's own rating, recorded not derived
    tls_versions: tuple[str, ...]
    # Further OpenSSL spellings of the same suite (`EDH-RSA-DES-CBC3-SHA` for
    # `DHE-RSA-DES-CBC3-SHA`), from OpenSSL's own ssl3.h / tls1.h.
    openssl_aliases: tuple[str, ...] = ()
