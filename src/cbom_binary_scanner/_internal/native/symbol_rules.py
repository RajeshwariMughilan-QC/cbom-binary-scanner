"""Algorithm attribution from a symbol name — shared by the build-time corpus
harvest (`scripts/harvest_symbols.py`) and scan-time attribution of a target's
own symbol table (`native/symbol_table.py`), so the two cannot drift.

Moved here from the harvest script in W1b P2 (docs/plans/w1b-general-attribution.md).
The rules — word tokens rather than substrings, corroboration for words that are
also English, schemes over base algorithms, constructions over primitives, cipher
modes past key sizes — are the ones W1 measured (docs/research/0004 and the
roadmap's W1 log). Their vocabulary is now `x1/vocabulary_generated.py`, compiled
from CycloneDX, OpenSSL, BouncyCastle and liboqs, on top of the W1 token list.
"""

from __future__ import annotations

import functools
import itertools
import re
from collections.abc import Iterable

from cbom_binary_scanner._internal.x1.vocabulary_generated import VOCABULARY

# Algorithm tokens worth looking for inside a symbol name. Deliberately the
# vocabulary the profiles already use, so the report answers "which existing
# profile could this strengthen" rather than inventing new identities.
_ALGORITHM_TOKENS = (
    "aes",
    "des",
    "rc4",
    "rc2",
    "blowfish",
    "camellia",
    "aria",
    "seed",
    "sm4",
    "chacha",
    "poly1305",
    "md5",
    "md4",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "sha3",
    "shake",
    "keccak",
    "blake2",
    "ripemd",
    "rsa",
    "dsa",
    "dh",
    "ecdsa",
    "ecdh",
    "ed25519",
    "ed448",
    "x25519",
    "x448",
    "curve25519",
    "hmac",
    "pbkdf2",
    "hkdf",
    "scrypt",
    "argon2",
    "ml_kem",
    "ml_dsa",
    "mlkem",
    "mldsa",
    "slh_dsa",
    "kyber",
    "dilithium",
    "gost",
    "idea",
    "cast",
    "whirlpool",
)

_NOISE = re.compile(r"^(_|\.|\$)")

# One split rule, shared, so tokenizing and ordering cannot drift apart.
_SPLIT = r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Za-z])(?=[0-9])"

# Block-cipher modes. Used to disambiguate algorithm names that are also
# ordinary English words: the SEED cipher spells itself `EVP_seed_cbc`, so a
# mode next to it is what distinguishes it from a random seed.
_CIPHER_MODES = frozenset(
    {"cbc", "ecb", "cfb", "cfb1", "cfb8", "cfb64", "ofb", "ctr", "gcm", "ccm", "xts", "wrap"}
)

# Algorithm tokens that are also ordinary words, and so may only be attributed
# with corroboration. Measured on the corpus: `seed` produced 29 attributions
# and **all 29 were random seeds** (`EVP_PKEY_get_private_seed`,
# `crypto_box_seed_keypair`, `MLDSA44_private_key_from_seed`) — not one was the
# SEED block cipher. See docs/research/0004-attribution-rule-validation.md.
_NEEDS_MODE = frozenset({"seed", "idea"})


def _tokenize(symbol: str) -> set[str]:
    """Split a symbol into its name parts.

    Substring matching is not good enough and the corpus says so loudly:
    `EVP_CIPHER_get0_description` contains "des", and a substring rule
    attributed 59 such symbols to DES. Splitting on underscores, digit
    boundaries and camelCase humps drops every one of them while keeping
    `EVP_des_ede3_cbc` and `mbedtls_des_setkey_enc`.
    """
    parts = re.split(_SPLIT, symbol)
    tokens = {part.lower() for part in parts if part}
    # Multi-part algorithm names (`ml_kem`, `slh_dsa`) survive the split as
    # adjacent tokens, so rejoin neighbours to recover them.
    ordered = [part.lower() for part in parts if part]
    pairs = list(itertools.pairwise(ordered))
    tokens.update(f"{a}_{b}" for a, b in pairs)
    tokens.update(f"{a}{b}" for a, b in pairs)
    return tokens


def _ordered_parts(symbol: str) -> list[str]:
    return [part.lower() for part in re.split(_SPLIT, symbol) if part]


def _is_namespaced_class(symbol: str, token: str) -> bool:
    """`Botan::IDEA`, `CryptoPP::SEED`: the symbol is exactly a class qualified by
    its namespace and the class name is the algorithm in capitals. Unlike the bare
    word (`mbedtls_ctr_drbg_seed`, `idea` in prose) this cannot be anything else;
    a lower-case `Outer::seed` is a method and does not qualify."""
    return re.fullmatch(rf"[A-Za-z_][A-Za-z0-9_]*::{token.upper()}", symbol) is not None


def _has_adjacent_mode(parts: list[str], token: str) -> bool:
    """A cipher-mode token immediately beside ``token`` in the symbol name."""
    for index, part in enumerate(parts):
        if part != token:
            continue
        neighbours = parts[max(0, index - 1) : index] + parts[index + 1 : index + 2]
        if any(n in _CIPHER_MODES for n in neighbours):
            return True
    return False


def matched_algorithms(symbol: str) -> tuple[str, ...]:
    """Every algorithm this symbol names, most-significant first.

    Returning the set rather than one token is the point: `EVP_hpke_hkdf_sha256`
    names two algorithms and reporting only one loses real information. Three
    rules, each of which fixes a measured defect (dossier 0004):

    - **A token that is a proper substring of another match is dropped.** `dsa`
      is a substring of `ml_dsa`, and the old first-match-wins rule reported
      every `EVP_pkey_ml_dsa_44` as classical DSA — a post-quantum signature
      attributed to the quantum-vulnerable algorithm it exists to replace.
    - **Common words need corroboration.** See `_NEEDS_MODE`.
    - **Order is by position in the symbol, not by position in a hand-written
      list.** These APIs name the primary algorithm first and its parameters
      after (`crypto_kdf_hkdf_sha256_extract`, `EVP_aead_aes_128_ctr_hmac_sha256`),
      so the earliest match is the subject. The old list order attributed all
      24 HKDF symbols in the corpus to their hash.
    """
    tokens = _tokenize(symbol)
    matched = [token for token in _ALGORITHM_TOKENS if token in tokens]
    if not matched:
        return ()

    # Adjacency, not mere presence. `EVP_seed_cbc` names the SEED cipher in a
    # mode; `mbedtls_ctr_drbg_seed` is a CTR-DRBG being seeded, and a rule that
    # only asked "is any mode token somewhere in this symbol" accepted it --
    # found by the X3 harness, which had it as ground truth for a SEED cipher
    # mbedTLS does not implement.
    parts = _ordered_parts(symbol)
    matched = [
        t
        for t in matched
        if t not in _NEEDS_MODE or _has_adjacent_mode(parts, t) or _is_namespaced_class(symbol, t)
    ]
    # `dsa` loses to `ml_dsa`; `sha256` does not lose to `sha3`, since neither
    # contains the other.
    matched = [t for t in matched if not any(t != other and t in other for other in matched)]
    if not matched:
        return ()

    compact = symbol.lower().replace("_", "")

    def position(token: str) -> tuple[int, int]:
        found = compact.find(token.replace("_", ""))
        # Ties (`ml_dsa` and `mldsa` start at the same place) go to the longer,
        # more specific spelling.
        return (found if found >= 0 else len(compact), -len(token))

    return tuple(sorted(matched, key=position))


def algorithm_of(symbol: str) -> str | None:
    """The single most significant algorithm a symbol names, or ``None``.

    Kept for callers that want one answer; `matched_algorithms` is the honest
    one when a symbol names a construction and its parameters both.
    """
    matched = matched_algorithms(symbol)
    return matched[0] if matched else None


# Vocabulary beyond the profiles': algorithms a manual inventory of the corpus
# found by symbol name that no profile names. Not a guess list — each was
# observed in a corpus library's own symbol table.
_W1_TOKENS = (
    "sha224",
    "blake2b",
    "blake2s",
    "md2",
    "sm3",
    "sm2",
    "tiger",
    "streebog",
    "siphash",
    "twofish",
    "serpent",
    "threefish",
    "kasumi",
    "khazad",
    "anubis",
    "noekeon",
    "skipjack",
    "xtea",
    "rc5",
    "rc6",
    "safer",
    "multi2",
    "desx",
    "cast5",
    "cast128",
    "cast6",
    "cast256",
    "kuznyechik",
    "sober128",
    "salsa20",
    "xsalsa20",
    "xchacha20",
    "cmac",
    "gmac",
    "kmac",
    "pmac",
    "xcbc",
    "pelican",
    "umac",
    "ocb",
    "eax",
    "ccm",
    "siv",
    "xts",
    "gcm",
    "pbkdf1",
    "bcrypt",
    "balloon",
    "srp",
    "spake2",
    "hpke",
    "ecies",
    "elgamal",
    "mceliece",
    "xmss",
    "lms",
    "frodo",
    "ntru",
    "falcon",
    "sphincs",
    "yarrow",
    "fortuna",
    "drbg",
    # W1 P4 — per-library spellings the reference showed missing
    "oaep",  # RSA-OAEP: RSA_padding_add_PKCS1_OAEP, rsaes_oaep, pkcs_1_oaep_encode
    "pss",  # RSA-PSS: rsassa_pss_sign, wc_RsaPSS_Sign, pkcs_1_pss_encode
    "pssr",  # Botan's PSSR class
    "prf",  # TLS PRF, only beside a TLS token (see _PRF_CONTEXT)
    "tripledes",  # Botan's TripleDES class
    "omac",  # LibTomCrypt's name for CMAC
    "f9",  # LibTomCrypt's KASUMI f9 MAC
    "rmd128",  # LibTomCrypt's RIPEMD family
    "rmd160",
    "rmd256",
    "rmd320",
    "kseed",  # LibTomCrypt's SEED descriptor
    "dhm",  # mbedTLS's Diffie-Hellman module
    "eddsa",
    "kbkdf",  # SP 800-108
    "sshkdf",
    "sskdf",  # SP 800-56C
    "x963kdf",
    "pkcs12",  # the PKCS #12 KDF, only beside key/gen/kdf
    "hmacsha",  # libsodium's crypto_auth_hmacsha256/512
    "scryptsalsa",  # libsodium's crypto_pwhash_scryptsalsa208sha256
    "ecc",  # LibTomCrypt/wolfSSL ECC API; resolved by operation (see _ECC_OPERATION)
)
_W1_VOCABULARY = _ALGORITHM_TOKENS + tuple(t for t in _W1_TOKENS if t not in _ALGORITHM_TOKENS)

# W1b: the generated vocabulary (x1/vocabulary_generated.py — CycloneDX, OpenSSL,
# BouncyCastle, liboqs). The W1 tokens above keep their measured names and
# rules; the vocabulary adds every algorithm they do not name.
_VOCABULARY_REF: dict[str, str] = {
    token: ref for token, ref, _how, _sources in VOCABULARY if token not in _W1_VOCABULARY
}
_ALL_TOKENS = _W1_VOCABULARY + tuple(sorted(_VOCABULARY_REF))
# A new vocabulary word with no digit could be English (`rabbit`, `tea`,
# `composite`): like `safer` and `eax`, it is attributed only beside an
# operation word. A digit (`gost28147`, `zuc128`) makes a name distinctive.
_UNPROVEN_WORDS = frozenset(t for t in _VOCABULARY_REF if t.isalpha())

# Tokens that are also ordinary words or register names: attributed only
# beside a mode or an operation word (`safer_ecb_encrypt`, `eax_init`,
# `tiger_done`), never on their own.
_NEEDS_OPERATION = (
    frozenset({"safer", "eax", "srp", "lms", "tiger", "anubis", "falcon", "f9"}) | _UNPROVEN_WORDS
)
_OPERATION_WORDS = _CIPHER_MODES | frozenset(
    {"desc", "encrypt", "decrypt", "setup", "keysched", "init", "update", "final", "done"}
    | {"memory", "process", "test", "compress"}
    | {"keypair", "encaps", "decaps", "encapsulate", "decapsulate"}  # KEM operations
    | {"verifier", "credentials"}  # gnutls_srp_verifier, gnutls_srp_set_*_credentials
)
# `sign`/`verify` corroborate only a signature scheme: Windows's
# `SHELL32_VerifySaferTrust` is the SAFER policy API, not the SAFER cipher.
_SIGNATURE_WORDS = frozenset({"sign", "verify", "keygen"})
_SIGNATURE_TOKENS = frozenset(
    {"falcon", "lms", "xmss", "mayo", "snova", "cross", "sphincs", "dilithium", "picnic"}
)


def _corroborators(token: str) -> frozenset[str]:
    return _OPERATION_WORDS | _SIGNATURE_WORDS if token in _SIGNATURE_TOKENS else _OPERATION_WORDS


# Context-only tokens: meaningless alone, specific beside these words.
_PRF_CONTEXT = frozenset({"tls", "tls1", "tls12", "tls13", "ssl3"})
_PKCS12_KDF_CONTEXT = frozenset({"key", "gen", "kdf"})
_ECC_OPERATION = {
    "sign": "ecdsa",
    "verify": "ecdsa",
    "shared": "ecdh",
    "secret": "ecdh",
    "dh": "ecdh",
}
# A construction names the algorithm a symbol implements; its parameter
# primitives follow it (`HMAC_DRBG` is a DRBG, `aes_cmac` a CMAC). Ciphers in
# a mode are not constructions here: `aes_128_gcm` stays AES-GCM.
_CONSTRUCTIONS = frozenset(
    {"drbg", "hkdf", "pbkdf1", "pbkdf2", "kbkdf", "sshkdf", "sskdf", "x963kdf", "hpke"}
    | {"ecies", "cmac", "omac", "gmac", "kmac", "pmac", "xcbc", "pelican", "f9", "prf"}
)
# wolfSSL's documented SHA-1 API is spelled without the digit (wc_InitSha,
# wc_ShaUpdate, wc_ShaFinal): library-scoped, since "sha" alone is ambiguous.
_LIBRARY_BARE_SHA = frozenset({"wolfssl"})

# Token -> canonical registry name. Existing profile names are reused so a
# harvested symbol merges with constant/OID evidence for the same algorithm.
_TOKEN_REF = {
    "chacha": "chacha20",
    "sha1": "sha-1",
    "sha224": "sha-224",
    "sha256": "sha-256",
    "sha384": "sha-384",
    "sha512": "sha-512",
    "keccak": "keccak-f1600",
    "ripemd": "ripemd-160",
    "ml_kem": "ml-kem",
    "mlkem": "ml-kem",
    "ml_dsa": "ml-dsa",
    "mldsa": "ml-dsa",
    "slh_dsa": "slh-dsa",
    "cast128": "cast5",
    "cast256": "cast6",
    "sober128": "sober-128",
    "mceliece": "classic-mceliece",
    "frodo": "frodokem",
    "sphincs": "slh-dsa",
    "oaep": "rsa-oaep",
    "pss": "rsa-pss",
    "pssr": "rsa-pss",
    "prf": "tls-prf",
    "tripledes": "3des",
    "omac": "cmac",
    "f9": "f9-mac",
    "rmd128": "ripemd-128",
    "rmd160": "ripemd-160",
    "rmd256": "ripemd-256",
    "rmd320": "ripemd-320",
    "kseed": "seed",
    "dhm": "dh",
    "sshkdf": "ssh-kdf",
    "x963kdf": "x963-kdf",
    "pkcs12": "pkcs12-kdf",
    "hmacsha": "hmac",
    "scryptsalsa": "scrypt",
}
_UNATTRIBUTABLE = frozenset({"cast"})  # bare `cast` is C++ vocabulary, not CAST5
_BLOCK_CIPHERS = frozenset(
    {"aes", "des", "3des", "camellia", "aria", "seed", "sm4", "blowfish", "cast5", "cast6"}
    | {"idea", "rc2", "rc5", "rc6", "twofish", "serpent", "kasumi", "noekeon", "xtea"}
)
_CNG_NAMESPACES = ("BCrypt", "NCrypt")  # Windows CNG API prefixes (bcrypt.dll, ncrypt.dll)
_DIGIT_LETTER = re.compile(r"(?<=[0-9])(?=[A-Za-z])")
_BETWEEN_CIPHER_AND_MODE = frozenset({"ede", "ede3", "crypt"})
# Composed onto a cipher (EVP_aes_128_ocb, EVP_aes_128_siv) but kept out of
# _CIPHER_MODES, which also gates the SEED/IDEA word rule.
_AEAD_MODES = frozenset({"ocb", "siv"})
_MODE_REF = {"cfb1": "cfb", "cfb8": "cfb", "cfb64": "cfb", "ofb64": "ofb", "wrap": "kw"}


def _w1_matched(symbol: str) -> list[str]:
    """`matched_algorithms` over the extended vocabulary, with the same three
    rules (word tokens, corroboration, substring-of-another-match dropped)."""
    tokens = _tokenize(symbol)
    matched = [token for token in _ALL_TOKENS if token in tokens]
    parts = _ordered_parts(symbol)
    matched = [
        t
        for t in matched
        if t not in _NEEDS_MODE or _has_adjacent_mode(parts, t) or _is_namespaced_class(symbol, t)
    ]
    matched = [
        t for t in matched if t not in _NEEDS_OPERATION or _beside(parts, t, _corroborators(t))
    ]
    matched = [t for t in matched if not any(t != o and t in o for o in matched)]
    compact = symbol.lower().replace("_", "")
    return sorted(
        matched,
        key=lambda t: (compact.find(t.replace("_", "")) % (len(compact) + 1), -len(t)),
    )


def _beside(parts: list[str], token: str, words: frozenset[str]) -> bool:
    """A corroborating word just before `token` or within the next three
    parts — LibTomCrypt puts a parameter between them (`safer_k64_desc`)."""
    for index, part in enumerate(parts):
        # `f9` tokenizes as f, 9: a token may span two adjacent parts
        width = 1 if part == token else 2 if "".join(parts[index : index + 2]) == token else 0
        if width and any(
            n in words
            for n in parts[max(0, index - 1) : index] + parts[index + width : index + width + 3]
        ):
            return True
    return False


# `PssCaptureSnapshot` is Windows process snapshotting: a scheme word names
# RSA-OAEP/PSS only beside RSA or PKCS #1 vocabulary, or as a qualified C++
# class (`Botan::OAEP`), where it cannot be anything else.
_RSA_SCHEME_CONTEXT = frozenset(
    {"rsa", "rsaes", "rsassa", "pkcs", "pkcs1", "emsa", "eme", "padding", "mgf1"}
)


def _in_context(word: str, parts: list[str], symbol: str = "") -> bool:
    if word in ("oaep", "pss"):
        return "::" in symbol or any(p in _RSA_SCHEME_CONTEXT for p in parts)
    if word == "shake":
        # SHAKE always carries its output length or sits in SHA-3 context;
        # wolfSSL's `DoHandShakeMsgType` camel-splits to hand, shake.
        compact = "".join(parts)  # `sha3_shake_init` arrives as sha, 3, shake, init
        return "sha3" in compact or "keccak" in compact or any(p in ("128", "256") for p in parts)
    if word == "prf":
        return any(p in _PRF_CONTEXT for p in parts)
    if word == "pkcs12":
        return any(p in _PKCS12_KDF_CONTEXT for p in parts)
    return True


def _bare_sha(parts: list[str]) -> bool:
    """`sha` with no digest size after it (wc_InitSha, wc_ShaUpdate). The
    tokenizer does not split digit->letter, so `wc_Sha256FinalRaw` arrives as
    sha, 256finalraw: a following part that starts with a digit is a size."""
    return any(
        p == "sha" and (i + 1 == len(parts) or not parts[i + 1][:1].isdigit())
        for i, p in enumerate(parts)
    )


def _followed_by(parts: list[str], token: str, nxt: str) -> bool:
    """`des3_desc` and `mbedtls_des3_crypt_cbc` split into des, 3, …"""
    return any(a == token and b == nxt for a, b in itertools.pairwise(parts))


def _mode_after(parts: list[str], token: str) -> str | None:
    """A cipher mode following `token`, skipping key-size parts:
    `aes_128_cbc` and `Camellia_256_GCM` both name the mode."""
    for index, part in enumerate(parts):
        if part != token:
            continue
        for following in parts[index + 1 : index + 5]:
            # key sizes, 3DES's `ede3`, and mbedTLS's `crypt` verb sit between
            # the cipher and its mode (`des_ede3_cbc`, `aes_crypt_xts`)
            if following.isdigit() or following in _BETWEEN_CIPHER_AND_MODE:
                continue
            if following in _CIPHER_MODES or following in _AEAD_MODES:
                return _MODE_REF.get(following, following)
            break
    return None


@functools.lru_cache(maxsize=65536)  # pure; a scan sees the same names repeatedly
def registry_ref_of(symbol: str, library: str = "") -> str | None:
    """The canonical algorithm a symbol names (its primary algorithm, with a
    cipher mode when one follows the cipher), or None."""
    if _NOISE.match(symbol):
        return None
    # The shared tokenizer splits letter->digit but not digit->letter, so
    # `wc_Sha256FinalRaw` would arrive as sha, 256finalraw. Attribution works
    # on a copy with that boundary marked; the marker itself is unchanged.
    symbol = _DIGIT_LETTER.sub("_", symbol)
    parts = _ordered_parts(symbol)
    if symbol.startswith(_CNG_NAMESPACES):
        # `BCryptEncrypt` is Windows CNG (bcrypt.dll), not the bcrypt password
        # hash: the prefix is the API's namespace and names no algorithm.
        return None
    if "arc4random" in symbol.lower().replace("_", ""):  # after the digit split
        # a libc random-number API whose generator is platform-defined
        # (ChaCha20 on OpenBSD/macOS), not a use of the RC4 cipher
        return "csprng"
    matched = [t for t in _w1_matched(symbol) if _in_context(t, parts, symbol)]
    if not matched:
        if library in _LIBRARY_BARE_SHA and _bare_sha(parts):
            return "sha-1"
        return None
    if matched[0] in _UNATTRIBUTABLE:
        return None
    constructions = [t for t in matched if t in _CONSTRUCTIONS]
    primary = constructions[0] if constructions else matched[0]
    if primary == "ecc":
        return next((_ECC_OPERATION[p] for p in parts if p in _ECC_OPERATION), None)
    if primary == "rsa":
        # the scheme is the finding: RSA_padding_add_PKCS1_OAEP is RSA-OAEP
        scheme = next((t for t in matched if t in ("oaep", "pss", "pssr")), None)
        if scheme is not None:
            primary = scheme
    if primary in ("chacha", "chacha20") and (
        "poly1305" in matched or "chacha20poly1305" in symbol.lower().replace("_", "")
    ):
        return "chacha20-poly1305"  # the tokenizer keeps `20poly` as one part
    if primary == "sha3" and "shake" in matched:
        primary = "shake"
    if primary == "blake2":
        # the digit boundary splits `blake2b` into blake, 2, b
        variant = next((b for a, b in itertools.pairwise(parts) if a == "2" and b in "bs"), None)
        if variant:
            primary = f"blake2{variant}"
    if primary == "desede" or (
        primary == "des"
        and (
            "ede" in parts or "ede3" in parts or "des3" in parts or _followed_by(parts, "des", "3")
        )
    ):
        primary = "3des"  # DES-EDE, the vocabulary's `desede` included, is 3DES
    ref = _TOKEN_REF.get(primary) or _VOCABULARY_REF.get(primary) or primary.replace("_", "-")
    if primary == "sha512":
        # SHA-512/224 and SHA-512/256 (FIPS 180-4 §5.3.6) are distinct algorithms
        after = parts[parts.index("sha") + 1 : parts.index("sha") + 3] if "sha" in parts else []
        truncation = next((p for p in after if p in ("224", "256")), None)
        if truncation is not None:
            ref = f"sha-512/{truncation}"
    if primary in _BLOCK_CIPHERS:
        mode = _mode_after(parts, "des" if primary == "3des" else primary)
        if mode is not None:
            ref = f"{ref}-{mode}"
    return ref


def _is_bare_name(marker: str, ref: str) -> bool:
    """`MD5`, `SHA_256`, `Twofish`: a marker that is nothing but the
    algorithm's own name. As a symbol it is real (OpenSSL exports `MD5()`,
    Botan has a `Twofish` class), but the scanner matches identifier-shaped
    strings anywhere in a file, and a bare name also appears in help text,
    name tables and protocol strings that prove nothing. A manual analyst
    rates name-only evidence "weak"; it does not belong in a symbol table."""

    def canon(text: str) -> str:
        return re.sub(r"[^a-z0-9]", "", text.lower())

    return canon(marker) in {canon(ref), canon(ref.split("-")[0])}


def attribute_symbol_table(names: Iterable[str]) -> list[tuple[str, str]]:
    """(algorithm, marker) for each name in a binary's own symbol tables that
    the rules attribute — scan-time attribution (W1b P3). C++ names contribute
    their Itanium components, as the harvest's do; names the exact attribution
    table already covers are the caller's to skip. Bare algorithm names are
    excluded here exactly as in the harvest, and for the same reason."""
    from cbom_binary_scanner._internal.native.api_markers import itanium_markers
    from cbom_binary_scanner._internal.x1.compiled import AMBIGUOUS_SYMBOLS, SYMBOL_ATTRIBUTION

    hits: list[tuple[str, str]] = []
    for raw_name in sorted(names):
        name = _c_name(raw_name)
        if name is None or name in SYMBOL_ATTRIBUTION or name in AMBIGUOUS_SYMBOLS:
            continue
        markers = (
            sorted(m.decode("ascii", "replace") for m in itanium_markers(name.encode()))
            if name.startswith(("_Z", "__Z"))
            else [name]
        )
        for marker in markers:
            ref = registry_ref_of(marker)
            if ref is not None and not _is_bare_name(marker, ref):
                hits.append((ref, marker))
    return hits


_GCC_CLONE = re.compile(r"\.(?:isra|part|constprop|cold|lto_priv|localalias)(?:\.\d+)*$")


def _c_name(name: str) -> str | None:
    """The C or C++ name a symbol-table entry stands for, or None.

    Go symbols (`internal/chacha8rand.block`, `runtime.aeshash`) are the Go
    package mapping's to attribute, from curated package paths — every Go
    binary carries the runtime's ChaCha8 generator, which is not a crypto
    asset the program chose. GCC's local clones keep their function's name
    before a suffix (`aes_init_key.isra.0`)."""
    if "/" in name:
        return None
    if "." in name:
        trimmed = _GCC_CLONE.sub("", name)
        return trimmed if "." not in trimmed else None
    return name
