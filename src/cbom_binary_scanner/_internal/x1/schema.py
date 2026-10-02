"""The Detection Profile schema (architecture doc §13).

A profile references a canonical algorithm identity (``registry_ref`` —
eventually a CycloneDX Cryptography Registry ID; the registry itself isn't
vendored yet, see docs/x1-knowledge-base.md) and adds the one thing that
registry doesn't publish: what this algorithm looks like in a compiled
binary. Two kinds of constants a profile can carry:

- ``BigIntegerConstant`` — a named arbitrary-precision integer (a field
  prime, a small curve coefficient, a modulus) that the materializer
  (Phase 4's other half, ``materializer.py``) expands into every storage
  layout a real implementation might use.
- ``FixedByteMarker`` — a constant that's a fixed byte sequence by
  definition, not a mathematical value with multiple representations (e.g.
  the PKCS#1 v1.5 DigestInfo prefix, or a DER-encoded OID) — there's nothing
  to materialize, so it's stored and matched as-is.

Every constant in every shipped profile must cite its source in
``sources`` — see docs/x1-knowledge-base.md's "how to add a profile"
section for the standard this is held to.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum


class QuantumRisk(IntEnum):
    """NIST quantum security levels, per architecture doc §12's table.
    Deliberately an int (not a bare descriptive enum) so "worse than"
    comparisons in the correlator/output phases are just `<`."""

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
    """One registered object identifier and the names it is published under.

    Sourced from OpenSSL's `objects.txt` (Apache-2.0), which is both the
    canonical OID/name table in practice and the naming vocabulary a large
    share of scanned binaries were compiled against — so a `short_name` here
    is frequently the literal string present in a binary's object table.
    """

    oid: str  # dotted decimal
    short_name: str | None
    long_name: str | None


@dataclass(frozen=True)
class AlgorithmVariant:
    """One naming pattern within a family, with the primitive it denotes —
    e.g. `AES[-(128|192|256)][-(GCM|CCM)]` -> `ae`. Patterns come from the
    CycloneDX Cryptography Registry, which publishes them precisely so that
    tools can normalise a recovered algorithm string without each inventing
    its own table."""

    pattern: str
    primitive: str | None


@dataclass(frozen=True)
class AlgorithmFamilyDef:
    """A registry algorithm family: its name, the documents that standardise
    it, and its naming variants. Richer than the bare family-name enum
    previously vendored into `cbom/cyclonedx_registry_data.py`, which could
    say *whether* a name was valid but nothing about what it meant."""

    family: str
    standards: tuple[tuple[str, str], ...]  # (name, url)
    variants: tuple[AlgorithmVariant, ...]

    @property
    def primitives(self) -> tuple[str, ...]:
        seen = {v.primitive for v in self.variants if v.primitive is not None}
        return tuple(sorted(seen))


@dataclass(frozen=True)
class TlsCodePoint:
    """A TLS cipher-suite or supported-group code point as IANA registers it.

    `recommended` is IANA's own column, not our judgement — it is the closest
    thing to an authoritative "should this still be in use" signal, and
    keeping it as recorded data rather than a derived verdict is the same
    discipline the rest of this package applies to evidence.
    """

    value: str  # "0x13,0x01" for suites; a decimal string for groups
    name: str
    recommended: bool
    reference: str


class CurveScanTier(Enum):
    """How far a standard curve's parameters are carried into scanning.

    Tiering exists because scan cost is linear in patterns and was measured,
    not guessed: `bytes.find` over a 10 MiB buffer costs ~1.06 ms per
    pattern, and the vendored curve database yields 157 unique prime-field
    curves. Materializing every parameter of every one of them would put
    ~4,000 patterns in the default path — a ~16x N3b regression — to detect
    curves that essentially no shipped software uses.

    So identity coverage and scanning coverage are deliberately different
    sizes: every curve is *named* (for OID matching and CBOM output), and a
    curated set is *scanned* by default. `EXTENDED` is not a lesser claim
    about the curve, only a statement about default cost.
    """

    PRIMARY = "primary"  # scanned by N3b by default — curves real software deploys
    EXTENDED = "extended"  # parameters carried; scanned only when explicitly requested
    # Parameters are not plain integers (extension/tower fields carry
    # polynomial coefficient vectors), so there is nothing for the
    # materializer to expand — the curve is still named and OID-matched.
    IDENTITY_ONLY = "identity_only"


@dataclass(frozen=True)
class StandardCurve:
    """One mathematically distinct standard curve, with every standard name
    that refers to it.

    Deduplicated by parameters rather than by name, because the same curve
    is published under several names by several bodies — P-256, secp256r1
    and prime256v1 are one curve with one parameter set and two OIDs, and
    treating them as three would triple the scan cost while reporting the
    same finding three times.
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


class HookLibrary(Enum):
    """Which cryptographic implementation a hook belongs to, and therefore
    which upstream source is the authority for the symbol's spelling.

    Not a platform: OpenSSL is hooked on Linux, macOS and Windows alike, and
    a Windows target may use CNG, OpenSSL or both in one process.
    """

    OPENSSL = "openssl"
    CNG = "cng"  # Windows Cryptography API: Next Generation (bcrypt/ncrypt)
    COMMONCRYPTO = "commoncrypto"  # macOS/iOS
    JCA = "jca"  # Java Cryptography Architecture — JVM and Android


class HookOperation(Enum):
    """What a hooked entry point does.

    Deliberately a *separate* enum from ``dynamic.schema.Operation`` with the
    same values, rather than an import of it: the knowledge base must not
    depend on one of its consumers. ``dynamic/hooks.py`` maps between the two
    explicitly and a test asserts that mapping is total, so the two cannot
    drift apart silently — which is the failure an import would have
    prevented and a bare string would have invited.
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
    """How a hook learns *which* algorithm is in play at the call site.

    Every member describes asking the library, never inferring from context —
    the rule `dynamic/schema.py` states as "populated only from a value the
    target library/runtime itself reported". A hook whose identity cannot be
    resolved this way is ``UNRESOLVED`` and reports no algorithm at all
    rather than a plausible guess.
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
    """The steps a collector takes to resolve an algorithm name at a hook.

    ``resolver_symbols`` are themselves verified present in the vendored
    upstream export list at generation time — a plan that would call a
    function the library no longer exports fails generation rather than
    failing silently in a live process.

    ``argument_index`` indexes the arguments of ``resolver_symbols[0]`` when
    a resolver is named, and of the hooked symbol otherwise. Stated here
    because the two readings differ for CNG, where the algorithm name is an
    argument of ``BCryptOpenAlgorithmProvider`` rather than of the operation
    being reported.
    """

    source: IdentitySource
    argument_index: int | None = None
    resolver_symbols: tuple[str, ...] = ()


@dataclass(frozen=True)
class HookDef:
    """One entry point worth instrumenting.

    ``owner`` is the declaring type for managed runtimes (``javax.crypto.Cipher``)
    and ``None`` for a native export, which is what lets one table serve both
    a native hooker and a Java bridge without a second shape.

    ``deprecated_upstream`` is recorded, not acted on: OpenSSL marks several
    of these ``DEPRECATEDIN_3_0`` while still exporting them, and software in
    the field still calls them — which is precisely why they are worth
    hooking. It is reported so a CBOM reader knows the call site was to a
    deprecated interface.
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
    """A named algorithm-identifier constant and the literal string it
    expands to — e.g. CNG's ``BCRYPT_RSA_ALGORITHM`` -> ``"RSA"``.

    Windows is the one platform where the algorithm arrives at the hook as a
    plain string rather than a handle or a numeric id, so this table is what
    turns that string into a name the rest of the pipeline already knows.
    """

    constant: str
    value: str


@dataclass(frozen=True)
class IdentityProbe:
    """A function hooked *only* to learn an identity, never to report an
    event of its own.

    CNG is why this exists, and it needs *two* levels. ``BCryptEncrypt``
    receives a key handle; that key handle came from
    ``BCryptGenerateSymmetricKey``, which received an algorithm handle; and
    only ``BCryptOpenAlgorithmProvider`` ever saw the algorithm as a string.
    So a probe records one link of that chain — read a name (from a string
    argument, or by looking up a handle already bound) and attach it to the
    handle the call is about to issue.

    Keeping probes in their own table means a probe can never be mistaken
    for an observation: the hook table stays a list of things that produce
    events, and this stays a list of things that only make those events
    nameable.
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
    """One member of a C enumeration a library uses to name an algorithm.

    `value` is what a hook actually sees at the call site; `constant` is the
    spelling in the vendored header; `name` is the algorithm it denotes with
    the enum's own prefix stripped.

    Generated rather than transcribed, and CommonCrypto shows why:
    `kCCHmacAlgSHA224` is the *last* member of its enumeration, value 5,
    sitting after SHA512 — the one place a hand-written table would almost
    certainly have guessed 2 and reported every SHA-224 HMAC as something
    else. Implicit values are resolved by counting, exactly as a C compiler
    does.
    """

    constant: str
    value: int
    name: str


@dataclass(frozen=True)
class OidAttribution:
    """One scannable object identifier and what a match for it means.

    The compiled OID index (`x1/compiled.py`, built by
    `scripts/compile_x1.py`) is keyed by an OID's *DER content octets*
    rather than its dotted string, because that is what the scanner
    actually recovers from a buffer — decoding back to dotted notation per
    candidate would be work done once per binary position instead of once
    per catalog entry.

    `source` records which tier the entry came from, so a surprising hit is
    traceable to a profile, to the vendored curve database, or to a named
    arc of OpenSSL's `objects.txt` — never to "the table said so".
    """

    oid: str  # dotted decimal
    registry_ref: str
    source: str


@dataclass(frozen=True)
class CipherSuite:
    """One TLS cipher suite, decomposed into the algorithms it denotes.

    IANA registers the name and the code point; it does not publish the
    decomposition, and neither does the CycloneDX registry. Without it, a
    suite recovered from a config file or a live handshake can be reported
    only as an opaque string — which is a component nobody can act on, since
    the whole question a CBOM answers is *which algorithms are in use*.

    `key_exchange` and `authentication` are `None` for TLS 1.3 suites, where
    both are negotiated independently of the suite rather than named by it.
    That is a real property of the protocol version, not missing data, and
    conflating the two would report every TLS 1.3 suite as having unknown
    key exchange.

    `openssl_name` and `gnutls_name` are those implementations' own spellings
    (`ECDHE-RSA-AES128-GCM-SHA256` against IANA's
    `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`) — the strings that actually
    appear in an `openssl.cnf`, and the reason a config scanner could not
    previously match what it read against a registry.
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
