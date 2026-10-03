"""Quantum-risk verdicts for every name the scanner can emit (W2, dossier 0011).

`crypto_registry.py` classifies ~100 names directly. Everything else the
scanner emits reaches a verdict here, in one of four ways, each citing its
source:

1. **Decomposition** to a registry entry: a key size and a mode are dropped
   (`aes-128-gcm` -> AES-128, `3des-cbc` -> 3DES), an `X-with-Y` / `XwithY`
   name resolves to the part that carries the quantum risk (`SHA256withRSA`
   -> RSA, `PBKDF2WithHmacSHA256` -> PBKDF2), and a primitive-level table
   resolves to its algorithm (`sha256-compression` -> SHA-256).
2. **Curves**: any curve in the vendored std-curves registry is an elliptic-
   curve group, broken by Shor's algorithm (NIST IR 8547 Table 4); its
   classical strength is read off its field size through SP 800-57 Pt 1
   Table 2. No number is typed: the field size comes from std-curves.
3. **Base entries** below. Numbers appear only where a vendored NIST table
   states them; an algorithm NIST never assessed gets a categorical verdict
   (Shor-vulnerable or Grover-only) with no strength or category.
4. **Not an algorithm** (`tls`, `x.509`, `JKS`): said so, since a protocol or
   format carries the risk of whatever it uses.

Never raises; returns `None` only for a name none of the four reaches.
"""

from __future__ import annotations

import re

from cbom_binary_scanner._internal.cbom.crypto_registry import RegistryEntry, lookup
from cbom_binary_scanner._internal.x1.curves_generated import CURVES_BY_NAME
from cbom_binary_scanner._internal.x1.identity_generated import ALGORITHM_FAMILY_DEFS
from cbom_binary_scanner._internal.x1.vocabulary_generated import VOCABULARY

_DOCS = "vendor/nist-transition-docs"
_SHOR = (
    f"NIST IR 8547 ipd §4.1 ({_DOCS}): public-key schemes on factoring or discrete "
    "logarithms are broken by a cryptographically relevant quantum computer"
)
_IR8547_SIG = (
    f"NIST IR 8547 ipd Table 2 ({_DOCS}): deprecated after 2030 (112-bit), disallowed after 2035"
)
_IR8547_KE = (
    f"NIST IR 8547 ipd Table 4 ({_DOCS}): deprecated after 2030 (112-bit), disallowed after 2035"
)
_GROVER = (
    f"NIST IR 8547 ipd §4.1.3 ({_DOCS}): symmetric primitives are significantly less "
    "vulnerable to quantum attack (Grover only)"
)
_NOT_NIST = _GROVER + "; not NIST-approved, so NIST assigns no strength or category"
_HASH_BASED = (
    f"NIST IR 8547 ipd Table 3 ({_DOCS}): LMS/HSS and XMSS (SP 800-208) are post-quantum "
    "digital signatures"
)
_NOT_ALGORITHM = (
    "not an algorithm (a protocol, format, API or family label): its risk is that of the "
    "algorithms it carries, each reported separately"
)
_SHOR_REPLACEMENT_SIG = "ML-DSA (FIPS 204)"
_SHOR_REPLACEMENT_KE = "ML-KEM (FIPS 203)"


def _entry(
    primitive: str,
    source: str,
    *,
    quantum: int | None = None,
    classical: int | None = None,
    replacement: str | None = None,
    hndl: bool = False,
    family: str | None = None,
) -> RegistryEntry:
    return RegistryEntry(
        primitive=primitive,
        algorithm_family=family,
        classical_security_level=classical,
        nist_quantum_security_level=quantum,
        migration_replacement=replacement,
        harvest_now_decrypt_later=hndl,
        source=source,
    )


def _shor(primitive: str, source: str, *, family: str | None = None) -> RegistryEntry:
    signing = primitive == "signature"
    return _entry(
        primitive,
        source,
        quantum=0,
        replacement=_SHOR_REPLACEMENT_SIG if signing else _SHOR_REPLACEMENT_KE,
        hndl=not signing,
        family=family,
    )


def _symmetric(primitive: str, source: str = _NOT_NIST) -> RegistryEntry:
    return _entry(primitive, source)


def _not_algorithm(primitive: str = "other") -> RegistryEntry:
    return _entry(primitive, _NOT_ALGORITHM)


def _key(name: str) -> str:
    return "".join(ch for ch in name.upper() if ch.isalnum())


_BASE: dict[str, RegistryEntry] = {
    # Quantum-vulnerable public-key families NIST lists by name.
    "EDDSA": _shor("signature", f"{_IR8547_SIG}; {_SHOR}", family="EdDSA"),
    "ECDHE": _shor("key-agree", f"{_IR8547_KE}; {_SHOR}", family="ECDH"),
    "MQV": _shor("key-agree", f"{_IR8547_KE}; {_SHOR}"),
    # Public-key schemes NIST does not list, on the same broken problems.
    "XDH": _shor("key-agree", f"{_SHOR}; X25519/X448 Diffie-Hellman (RFC 7748)"),
    "DHKEM": _shor("kem", f"{_SHOR}; DHKEM is a KEM over (EC)DH (RFC 9180 §4.1)"),
    "ELGAMAL": _shor("pke", f"{_SHOR}; ElGamal is discrete-logarithm based"),
    "SM2": _shor("signature", f"{_SHOR}; SM2 is elliptic-curve based (GB/T 32918)"),
    "ECIES": _shor("pke", f"{_SHOR}; ECIES is elliptic-curve Diffie-Hellman based"),
    "SRP": _shor("key-agree", f"{_SHOR}; SRP is discrete-logarithm based (RFC 2945)"),
    "SPAKE2": _shor("key-agree", f"{_SHOR}; SPAKE2 is discrete-logarithm based (RFC 9382)"),
    "GOSTR341094": _shor("signature", f"{_SHOR}; GOST R 34.10 is discrete-logarithm based"),
    "GOSTR3410": _shor("signature", f"{_SHOR}; GOST R 34.10 is discrete-logarithm based"),
    "ASYMMETRICUNSPECIFIEDMODEXPAPIONLY": _shor(
        "pke", f"{_SHOR}; modular exponentiation underlies RSA, DH and DSA alike"
    ),
    # Post-quantum hash-based signatures.
    "LMS": _entry("signature", _HASH_BASED),
    "LMOTS": _entry("signature", _HASH_BASED),
    "HSS": _entry("signature", _HASH_BASED),
    "XMSS": _entry("signature", _HASH_BASED),
    # NIST-approved symmetric constructions: strength is the underlying primitive's.
    "GCM": _symmetric("ae", f"{_GROVER}; GCM, SP 800-38D; strength is the block cipher's"),
    "GHASH": _symmetric("mac", f"{_GROVER}; GHASH is GCM's hash (SP 800-38D)"),
    "GMAC": _symmetric("mac", f"{_GROVER}; GMAC, SP 800-38D; strength is the block cipher's"),
    "CCM": _symmetric("ae", f"{_GROVER}; CCM, SP 800-38C; strength is the block cipher's"),
    "XTS": _symmetric("block-cipher", f"{_GROVER}; XTS-AES, SP 800-38E"),
    "CMAC": _symmetric("mac", f"{_GROVER}; CMAC, SP 800-38B; strength is the block cipher's"),
    "KW": _symmetric("key-wrap", f"{_GROVER}; key wrap, SP 800-38F"),
    "HMAC": _symmetric("mac", f"{_GROVER}; HMAC (FIPS 198-1); strength is the hash's"),
    "KMAC": _symmetric("mac", f"{_GROVER}; KMAC (SP 800-185)"),
    "KMAC128": _symmetric("mac", f"{_GROVER}; KMAC128 (SP 800-185)"),
    "KMAC256": _symmetric("mac", f"{_GROVER}; KMAC256 (SP 800-185)"),
    "DRBG": _symmetric("drbg", f"{_GROVER}; DRBG mechanisms of SP 800-90A"),
    "CTRDRBG": _symmetric("drbg", f"{_GROVER}; CTR_DRBG (SP 800-90A)"),
    "HMACDRBG": _symmetric("drbg", f"{_GROVER}; HMAC_DRBG (SP 800-90A)"),
    "HASHDRBG": _symmetric("drbg", f"{_GROVER}; Hash_DRBG (SP 800-90A)"),
    "KBKDF": _symmetric("kdf", f"{_GROVER}; KBKDF (SP 800-108)"),
    "SSKDF": _symmetric("kdf", f"{_GROVER}; one-step KDF (SP 800-56C)"),
    "SSHKDF": _symmetric("kdf", f"{_GROVER}; SSH KDF (SP 800-135)"),
    "TLSPRF": _symmetric("kdf", f"{_GROVER}; TLS PRF (SP 800-135)"),
    "SHA3": _symmetric("hash", f"{_GROVER}; SHA-3 (FIPS 202): IR 8547 Table 7 by variant"),
    "SHAKE": _symmetric("xof", f"{_GROVER}; SHAKE (FIPS 202): IR 8547 Table 7 by variant"),
    # NIST-disallowed (SP 800-131A Rev. 2 Table 1).
    "SKIPJACK": _entry(
        "block-cipher",
        f"NIST SP 800-131A Rev. 2 ({_DOCS}): SKIPJACK disallowed for applying protection",
        quantum=0,
        replacement="AES-256",
    ),
    "MD2": _entry(
        "hash",
        "RFC 6149: MD2 moved to Historic status (collision and preimage attacks)",
        quantum=0,
        replacement="SHA-256",
    ),
    # Not NIST-approved: categorical, Grover-only.
    **{
        name: _symmetric(primitive)
        for primitive, names in (
            (
                "block-cipher",
                "ANUBIS KHAZAD CAMELLIA SERPENT TWOFISH THREEFISH SHACAL2 KASUMI KUZNYECHIK "
                "GOST28147 GOST89 GOST2814789 LEA MULTI2 NOEKEON RC5 RC6 SAFER XTEA CAST6 DESX",
            ),
            ("stream-cipher", "HC128 HC256 SALSA20 XSALSA20 CHACHA20 XCHACHA20 SOBER128"),
            (
                "hash",
                "BLAKE2 BLAKE2B BLAKE2S RIPEMD128 RIPEMD256 RIPEMD320 SM3 STREEBOG TIGER "
                "KECCAK KECCAK224 KECCAK256 KECCAK384 KECCAK512",
            ),
            ("mac", "PELICAN PMAC XCBC UMAC F9MAC"),
            ("ae", "EAX OCB SIV"),
            ("kdf", "PBKDF1 PBES2 PKCS12KDF BCRYPT BALLOON"),
            ("drbg", "CSPRNG SHA1PRNG SECURERANDOM RANDOMNUMBERGENERATOR FORTUNA YARROW"),
        )
        for name in names.split()
    },
    **{
        name: _shor(primitive, f"{_SHOR}; {why}")
        for primitive, why, names in (
            ("signature", "a DSA/ECDSA variant", "DDSA DETDSA ECDDSA"),
            (
                "signature",
                "GOST R 34.10 / DSTU 4145 / SM9 / BLS are (EC)DLP-based",
                "ECGOST3410 ECGOST34102012 GOSTR3410 DSTU4145 SM9SIGN SM9 BLS BLSBN254",
            ),
            ("pke", "an integrated encryption scheme over (EC)DH", "IES XIES DHIES"),
            (
                "key-agree",
                "a (EC)DH / MQV / PAKE variant",
                "ECCDH ECCDHU ECDHC FFDHE FFMQV FINITEFIELDDIFFIEHELLMAN JPAKE X3DH OPAQUE3DH",
            ),
        )
        for name in names.split()
    },
    "WOTSP": _entry("signature", f"{_HASH_BASED}; W-OTS+ is XMSS's one-time scheme (RFC 8391)"),
    "XMSSMT": _entry("signature", _HASH_BASED),
    "MGF1": _symmetric("xof", f"{_GROVER}; MGF1 is hash-based (RFC 8017 §B.2.1)"),
    "PBES1": _symmetric(
        "kdf", f"{_NOT_NIST}; PBES1, RFC 8018 §6.1 (legacy, DES/RC2 with MD2/MD5/SHA-1)"
    ),
    **{
        name: _symmetric(primitive)
        for primitive, names in (
            ("block-cipher", "MAGMA TEA TNEPRES SHACAL DSTU7624"),
            ("stream-cipher", "GRAIN GRAIN128 GRAINV1 VMPC VMPCKSA3"),
            ("hash", "HARAKA DSTU7564 MDGOST94 MDGOST12256 MDGOST12512"),
            ("mac", "DESMAC64 DESEDEMAC64 ISO9797ALG3MAC AESCMACPRF THREEFISHCMAC GOSTMAC"),
            ("kdf", "PRFGOSTR341194"),
        )
        for name in names.split()
    },
    "HPKE": _entry("combiner", "RFC 9180: HPKE's quantum risk is that of its KEM"),
    "COMPOSITE": _entry("combiner", "a composite (hybrid) scheme: its risk is that of its parts"),
    # Not algorithms.
    **{
        name: _not_algorithm()
        for name in [
            "TLS",
            "X509",
            "PKIX",
            "JKS",
            "PKCS12",
            "SUNX509",
            "BLOCKCIPHERMODE",
            "ELLIPTICCURVE",
            "MODULARARITHMETIC",
            "NISTCURVES",
            "GOST",
            "MONTGOMERYCURVE",
            "HOLDINSTRUCTIONCALLISSUER",
            "HOLDINSTRUCTIONNONE",
            "HOLDINSTRUCTIONREJECT",
            "ONBASIS",
            "PPBASIS",
            "TPBASIS",
            "PRIMEFIELD",
            "PSPECIFIED",
            "SXNETID",
            "TC26DIGESTCONSTANTS",
        ]
    },
}

_PQC_CANDIDATE = (
    "post-quantum candidate from liboqs (vendor/liboqs) with no NIST standard (FIPS "
    f"203/204/205, SP 800-208) and no category in NIST IR 8547 ipd ({_DOCS}): presumed "
    "quantum-resistant by design, unassessed"
)
_PUBLIC_KEY_PRIMITIVES = frozenset({"signature", "pke", "key-agree", "kem"})

# Spellings that name a registry entry or a base entry above.
_ALIASES = {
    "3DES": "DESEDE",
    "DESEDE3": "DESEDE",
    "TDEA": "DESEDE",
    "CLASSICMCELIECE": "CMCE",
    "KECCAKF1600": "SHA3",
    "GOSTPI": "KUZNYECHIK",
    "SHA": "SHA1",
    "RIPEMD": "RIPEMD160",
    "RC4128": "RC4",
    "RSASSAPKCS1V15": "RSA",
    "RSASSAPKCS1": "RSA",
    "RSAESPKCS1": "RSA",
    "RSAENCRYPTION": "RSA",
    "ECPUBLICKEY": "EC",
    "DHPUBLICNUMBER": "DH",
    "HMACSHA": "HMAC",
    "AESGCM": "GCM",
    "ARGON2D": "ARGON2",
    "ARGON2I": "ARGON2",
    "ARGON2ID": "ARGON2",
    "MCELIECE": "CMCE",
    "EFRODOKEM": "FRODOKEM",
    "RAWRSASSAPSS": "RSAPSS",
    "RSAOAEPENCRYPTIONSET": "RSAOAEP",
    "RSASIGNATURE": "RSA",
    "PBE": "PBES1",
    "SLH": "SLHDSA",
    "TLS1PRF": "TLSPRF",
    "TLS12PRF": "TLSPRF",
    "TLS13PRF": "TLSPRF",
    "HMACGOSTR341194": "HMAC",
}

# Families recognised inside a longer OID name (`tc26-gost-3410-2012-256-paramseta`),
# checked in order: HMAC over a GOST hash is an HMAC first.
_CONTAINS = (
    ("SP800108", "KBKDF"),
    ("SP80056C", "SSKDF"),
    ("GMAC", "GMAC"),
    ("HMAC", "HMAC"),
    ("3410", "GOSTR3410"),
    ("28147", "GOST28147"),
    ("3411", "STREEBOG"),
)

_MODES = (
    "cbc|ecb|cfb1|cfb8|cfb64|cfb128|cfb|ofb64|ofb|ctr|gcm|ccm|xts|ocb|siv|kw|kwp|wrap|wrappad|eax"
)
_MODE_OR_SIZE = re.compile(rf"^(?P<base>.+?)[-_ ]?(?P<bits>\d{{3}})?(?:[-_ ]?(?:{_MODES}))?$")
_EDE = re.compile(r"^des[-_]?ede3?(?:[-_].*)?$")
_WITH = re.compile(r"[-_ ]?with[-_ ]?", re.IGNORECASE)


def _direct(name: str) -> RegistryEntry | None:
    key = _key(name)
    key = _ALIASES.get(key, key)
    return lookup(key) or _BASE.get(key)


_CURVES_FOLDED = {name.lower(): curve for name, curve in CURVES_BY_NAME.items()}


def _curve(name: str) -> RegistryEntry | None:
    curve = _CURVES_FOLDED.get(name.lower())
    if curve is None:
        return None
    bits = curve.field_bits
    # SP 800-57 Pt 1 Rev. 5 Table 2, ECC column: f = 160-223 -> 80, 224-255 -> 112,
    # 256-383 -> 128, 384-511 -> 192, 512+ -> 256. Below 160 the table says nothing.
    strength = next(
        (
            s
            for low, s in ((512, 256), (384, 192), (256, 128), (224, 112), (160, 80))
            if bits and bits >= low
        ),
        None,
    )
    return _entry(
        "key-agree",
        f"elliptic-curve group ({bits or 'unstated'}-bit field, vendor/std-curves): {_IR8547_KE}; "
        f"classical strength from NIST SP 800-57 Pt 1 Rev. 5 Table 2 ({_DOCS})",
        quantum=0,
        classical=strength,
        replacement=_SHOR_REPLACEMENT_KE,
        hndl=True,
    )


def _cyclonedx_primitives() -> dict[str, str]:
    """Pattern head -> CycloneDX primitive, for every variant in the vendored
    `cryptography-defs` (`AES[-{keyLength}]-GCM` -> `AES`... -> `ae`)."""
    out: dict[str, str] = {}
    for family in ALGORITHM_FAMILY_DEFS:
        for variant in family.variants:
            head = re.split(r"[\[{(]", variant.pattern, maxsplit=1)[0].rstrip("-")
            if variant.primitive and head:
                out.setdefault(_key(head), variant.primitive)
                out.setdefault(_key(family.family), variant.primitive)
    return out


_CYCLONEDX_PRIMITIVE = _cyclonedx_primitives()
_VOCABULARY_SOURCES = {_key(ref): sources for _token, ref, _how, sources in VOCABULARY}
_VOCABULARY_SOURCES.update({_key(token): sources for token, _ref, _how, sources in VOCABULARY})
# CycloneDX families whose public-key scheme rests on factoring or discrete logs.
_CLASSICAL_PUBLIC_KEY_HINTS = (
    "RSA",
    "DSA",
    "DH",
    "EC",
    "GOST",
    "SM2",
    "SM9",
    "BLS",
    "DSTU4145",
    "ELGAMAL",
    "MQV",
    "IES",
    "PAKE",
    "X3DH",
    "OPAQUE",
    "ED",
)


def _by_cyclonedx(key: str) -> RegistryEntry | None:
    sources = _VOCABULARY_SOURCES.get(key, "")
    primitive = _CYCLONEDX_PRIMITIVE.get(key)
    if "liboqs" in sources:
        return _entry(primitive or "unknown", _PQC_CANDIDATE)
    if primitive is None:
        return None
    cited = "family and primitive per CycloneDX cryptography-defs (vendor)"
    if primitive in _PUBLIC_KEY_PRIMITIVES:
        if key.startswith(_CLASSICAL_PUBLIC_KEY_HINTS) or "DH" in key:
            return _shor(primitive, f"{_SHOR}; {cited}")
        return None
    return _symmetric(primitive, f"{_NOT_NIST}; {cited}")


def _shorter(name: str) -> list[str]:
    """Progressively shorter forms of a compound name: `gostr3410-2001-cryptopro-a-paramset`
    -> `gostr3410-2001-cryptopro-a` -> ... -> `gostr3410`; `kyber1024` -> `kyber`;
    `hashml-dsa-44` -> `ml-dsa-44`."""
    forms = []
    if name.startswith("hash") and len(name) > 4:
        forms.append(name[4:])
    parts = [p for p in re.split(r"[-_/.]", name) if p]
    forms.extend("-".join(parts[:i]) for i in range(len(parts) - 1, 0, -1))
    trimmed = re.sub(r"\d+[a-z]*$", "", name)
    if trimmed and trimmed != name:
        forms.append(trimmed)
    return forms


def resolve(name: str) -> RegistryEntry | None:
    """The verdict for `name` when `crypto_registry.lookup` has none."""
    return _resolve(name.strip(), depth=0)


def _resolve(name: str, depth: int) -> RegistryEntry | None:
    if not name or depth > 3:
        return None
    found = _direct(name) or _curve(name)
    if found is not None:
        return found
    lower = name.lower()
    if lower.endswith("-compression"):
        return _resolve(lower.removesuffix("-compression"), depth + 1)
    if _EDE.match(lower) or lower.startswith("3des"):
        return _direct("DESEDE")
    parts = [p for p in _WITH.split(name) if p]
    if len(parts) == 2:
        verdicts = [v for v in (_resolve(p, depth + 1) for p in parts) if v is not None]
        broken = [v for v in verdicts if v.nist_quantum_security_level == 0]
        # The part a quantum computer breaks carries the verdict (`SHA256withRSA` is RSA);
        # otherwise the construction named first (`PBKDF2WithHmacSHA256` is PBKDF2).
        chosen = broken or verdicts
        return chosen[0] if chosen else None
    match = _MODE_OR_SIZE.match(lower)
    if match and match.group("base") != lower:
        base, bits = match.group("base"), match.group("bits")
        sized = _direct(f"{base}{bits}") if bits else None
        found = sized or _resolve(base, depth + 1)
        if found is not None:
            return found
    key = _key(name)
    for needle, target in _CONTAINS:
        if needle in key:
            return _direct(target)
    found = _by_cyclonedx(key)
    if found is not None:
        return found
    for shorter in _shorter(lower):
        found = _resolve(shorter, depth + 1)
        if found is not None:
            return found
    return None
