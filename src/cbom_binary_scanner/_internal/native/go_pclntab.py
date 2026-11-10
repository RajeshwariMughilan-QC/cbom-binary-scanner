"""Go `pclntab` symbol recovery (dossier 0002).

`pclntab` maps PCs to function names for stack traces. It survives
`-ldflags="-s -w"`, so it gives function names for stripped Go binaries.
On `docker.exe`: 40,020 names; 14 of 21 crypto packages found nothing else
does (ECDSA, ECDH, Ed25519, DES, RC4, MD5).

Linked, not proven invoked: Go's linker removes dead code, so hits are
`REACHABLE` at low confidence, but `reflect` and `//go:linkname` can keep dead
code, so `invoked` stays `UNKNOWN` (only M6 can say more).

The header is validated, not trusted. The magic is only 4 bytes, and
misreading the reserved `textStart` slot gives a bogus `funcnameOffset` that
can still look right (it did on `kubectl.exe`, not `docker.exe`).
`_plausible_name_table` catches it.

gccgo has no `pclntab`; its names come from `native/gccgo.py`.
`read_go_names` returns one `GoNames` either way, so package mapping is shared.
"""

from __future__ import annotations

import bisect
import itertools
import re
import struct
from dataclasses import dataclass
from enum import Enum

from cbom_binary_scanner._internal.native.gccgo import is_gccgo_binary
from cbom_binary_scanner._internal.native.gccgo import read_names as read_gccgo_names
from cbom_binary_scanner._internal.native.placement import sections_of

# Magics are chosen so a byte-swapped read never collides with another valid
# magic, which is how the format communicates endianness (go/src/internal/abi).
# The bool is whether the header carries the reserved slot that used to hold
# `textStart` between `nfiles` and `funcnameOffset`.
_GO12_MAGIC = 0xFFFFFFFB
_FORMATS: dict[int, tuple[str, bool]] = {
    0xFFFFFFFA: ("go1.16-1.17", False),
    0xFFFFFFF0: ("go1.18-1.19", True),
    0xFFFFFFF1: ("go1.20+", True),
}

# A header offset larger than this is not an offset — it is a virtual address
# that got read out of the reserved slot. Real `funcnameOffset` values sit a
# few dozen bytes past the header.
_MAX_SANE_HEADER_OFFSET = 0x100000

# Go symbol names are ASCII; generics and method values push the alphabet wide
# (`[]`, `*`, `{`, `;`) but never outside printable ASCII.
_GO_NAME = re.compile(rb"^[\x20-\x7e]+$")


class GoCryptoKind(Enum):
    """Kind of crypto package. Asymmetric and KEM/signature packages need migration."""

    ASYMMETRIC = "asymmetric"
    POST_QUANTUM = "post_quantum"
    PROTOCOL = "protocol"
    SYMMETRIC = "symmetric"
    HASH_MAC_KDF = "hash_mac_kdf"
    RANDOM = "random"


@dataclass(frozen=True)
class _Pkg:
    registry_ref: str
    kind: GoCryptoKind
    operation: str
    mode: str | None = None
    """The block-cipher mode, where the code binds one to ``registry_ref``."""


# Go import path -> what it means. Keyed on the exact package path; a name
# matches when it is `<path>.<something>`, never on substring, so
# `crypto/ed25519` cannot be claimed by a package merely containing that text.
#
# Deliberately *not* exhaustive over the crypto tree: a package earns an entry
# when its presence names an algorithm. `crypto/subtle` and `crypto/internal/
# alias` are real crypto packages that name nothing, so they are absent rather
# than mapped to a vague label.
# So are `crypto/elliptic`, `crypto/cipher`, `crypto/internal/nistec` and
# `crypto/internal/bigmod`: their labels were junk on the benchmark (0011);
# the curves and modes they serve are reported by name elsewhere.
_PACKAGES: dict[str, _Pkg] = {
    # --- Asymmetric: quantum-vulnerable, each one a migration ticket. -------
    "crypto/rsa": _Pkg("rsa", GoCryptoKind.ASYMMETRIC, "RSA operation"),
    "crypto/dsa": _Pkg("dsa", GoCryptoKind.ASYMMETRIC, "DSA signature"),
    "crypto/ecdsa": _Pkg("ecdsa", GoCryptoKind.ASYMMETRIC, "ECDSA signature"),
    "crypto/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
    "crypto/ecdh": _Pkg("ecdh", GoCryptoKind.ASYMMETRIC, "elliptic-curve key agreement"),
    "crypto/internal/edwards25519": _Pkg(
        "ed25519", GoCryptoKind.ASYMMETRIC, "Edwards-curve field arithmetic"
    ),
    "golang.org/x/crypto/curve25519": _Pkg(
        "curve25519", GoCryptoKind.ASYMMETRIC, "X25519 key agreement"
    ),
    "golang.org/x/crypto/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
    # --- Post-quantum. The package path names the parameter set where the -----
    # NTT constant tables structurally cannot (X1 knowledge base: the zeta
    # table is byte-identical across a whole scheme).
    # go1.24+: GCM over AES only (crypto/internal/fips140/aes/gcm takes an
    # *aes.Block), so the package names the cipher and the mode together.
    "crypto/internal/fips140/aes/gcm": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-GCM AEAD", mode="gcm"
    ),
    "crypto/internal/fips140/mlkem": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM operation"),
    "crypto/internal/fips140/mldsa": _Pkg("ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA signature"),
    "crypto/mlkem": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM operation"),
    # --- Protocol and certificate context. ----------------------------------
    "crypto/tls": _Pkg("tls", GoCryptoKind.PROTOCOL, "TLS protocol implementation"),
    "crypto/x509": _Pkg("x.509", GoCryptoKind.PROTOCOL, "X.509 certificate handling"),
    "golang.org/x/crypto/ssh": _Pkg("ssh", GoCryptoKind.PROTOCOL, "SSH protocol implementation"),
    "golang.org/x/crypto/acme": _Pkg("acme", GoCryptoKind.PROTOCOL, "ACME certificate issuance"),
    "golang.org/x/crypto/openpgp": _Pkg("openpgp", GoCryptoKind.PROTOCOL, "OpenPGP"),
    # --- Symmetric. ---------------------------------------------------------
    "crypto/aes": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES block cipher"),
    "crypto/des": _Pkg("des", GoCryptoKind.SYMMETRIC, "DES/3DES block cipher"),
    "crypto/rc4": _Pkg("rc4", GoCryptoKind.SYMMETRIC, "RC4 stream cipher"),
    "crypto/chacha20poly1305": _Pkg(
        "chacha20-poly1305", GoCryptoKind.SYMMETRIC, "AEAD construction"
    ),
    "golang.org/x/crypto/chacha20": _Pkg("chacha20", GoCryptoKind.SYMMETRIC, "ChaCha20 stream"),
    "golang.org/x/crypto/chacha20poly1305": _Pkg(
        "chacha20-poly1305", GoCryptoKind.SYMMETRIC, "AEAD construction"
    ),
    "golang.org/x/crypto/blowfish": _Pkg("blowfish", GoCryptoKind.SYMMETRIC, "Blowfish"),
    "golang.org/x/crypto/cast5": _Pkg("cast5", GoCryptoKind.SYMMETRIC, "CAST5"),
    "golang.org/x/crypto/twofish": _Pkg("twofish", GoCryptoKind.SYMMETRIC, "Twofish"),
    "golang.org/x/crypto/xtea": _Pkg("xtea", GoCryptoKind.SYMMETRIC, "XTEA"),
    "golang.org/x/crypto/salsa20": _Pkg("salsa20", GoCryptoKind.SYMMETRIC, "Salsa20 stream"),
    # `nacl` itself has no code: each construction is its own package.
    "golang.org/x/crypto/nacl/box": _Pkg(
        "curve25519", GoCryptoKind.ASYMMETRIC, "NaCl box (X25519, XSalsa20-Poly1305)"
    ),
    "golang.org/x/crypto/nacl/secretbox": _Pkg(
        "xsalsa20-poly1305", GoCryptoKind.SYMMETRIC, "NaCl secretbox"
    ),
    "golang.org/x/crypto/nacl/sign": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "NaCl sign"),
    "golang.org/x/crypto/nacl/auth": _Pkg(
        "hmac", GoCryptoKind.HASH_MAC_KDF, "NaCl auth (HMAC-SHA-512-256)"
    ),
    "golang.org/x/crypto/salsa20/salsa": _Pkg("salsa20", GoCryptoKind.SYMMETRIC, "Salsa20 core"),
    "golang.org/x/crypto/tea": _Pkg("tea", GoCryptoKind.SYMMETRIC, "TEA"),
    "golang.org/x/crypto/bn256": _Pkg("bn256", GoCryptoKind.ASYMMETRIC, "BN256 pairing"),
    "golang.org/x/crypto/ocsp": _Pkg("ocsp", GoCryptoKind.PROTOCOL, "OCSP"),
    "golang.org/x/crypto/pkcs12": _Pkg("pkcs12", GoCryptoKind.PROTOCOL, "PKCS #12 key store"),
    "golang.org/x/crypto/otr": _Pkg("otr", GoCryptoKind.PROTOCOL, "Off-the-Record messaging"),
    "golang.org/x/crypto/ssh/agent": _Pkg("ssh", GoCryptoKind.PROTOCOL, "SSH agent"),
    # --- Hash, MAC, KDF. ----------------------------------------------------
    "crypto/md5": _Pkg("md5", GoCryptoKind.HASH_MAC_KDF, "MD5 digest"),
    "crypto/sha1": _Pkg("sha-1", GoCryptoKind.HASH_MAC_KDF, "SHA-1 digest"),
    "crypto/sha256": _Pkg("sha-256", GoCryptoKind.HASH_MAC_KDF, "SHA-256 digest"),
    "crypto/sha512": _Pkg("sha-512", GoCryptoKind.HASH_MAC_KDF, "SHA-512 digest"),
    "crypto/sha3": _Pkg("sha-3", GoCryptoKind.HASH_MAC_KDF, "SHA-3 digest"),
    "crypto/hmac": _Pkg("hmac", GoCryptoKind.HASH_MAC_KDF, "HMAC"),
    "crypto/pbkdf2": _Pkg("pbkdf2", GoCryptoKind.HASH_MAC_KDF, "PBKDF2 derivation"),
    "crypto/hkdf": _Pkg("hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF derivation"),
    "golang.org/x/crypto/sha3": _Pkg("sha-3", GoCryptoKind.HASH_MAC_KDF, "SHA-3 digest"),
    "golang.org/x/crypto/blake2b": _Pkg("blake2b", GoCryptoKind.HASH_MAC_KDF, "BLAKE2b digest"),
    "golang.org/x/crypto/blake2s": _Pkg("blake2s", GoCryptoKind.HASH_MAC_KDF, "BLAKE2s digest"),
    "golang.org/x/crypto/ripemd160": _Pkg(
        "ripemd-160", GoCryptoKind.HASH_MAC_KDF, "RIPEMD-160 digest"
    ),
    "golang.org/x/crypto/md4": _Pkg("md4", GoCryptoKind.HASH_MAC_KDF, "MD4 digest"),
    "golang.org/x/crypto/argon2": _Pkg("argon2", GoCryptoKind.HASH_MAC_KDF, "Argon2 derivation"),
    "golang.org/x/crypto/bcrypt": _Pkg("bcrypt", GoCryptoKind.HASH_MAC_KDF, "bcrypt derivation"),
    "golang.org/x/crypto/scrypt": _Pkg("scrypt", GoCryptoKind.HASH_MAC_KDF, "scrypt derivation"),
    "golang.org/x/crypto/pbkdf2": _Pkg("pbkdf2", GoCryptoKind.HASH_MAC_KDF, "PBKDF2 derivation"),
    "golang.org/x/crypto/hkdf": _Pkg("hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF derivation"),
    # --- CSPRNG. ------------------------------------------------------------
    "crypto/rand": _Pkg("csprng", GoCryptoKind.RANDOM, "cryptographic random source"),
    # W1 P4: x/crypto packages the standard library vendors into crypto/tls,
    # and go1.22-1.23's internal homes of HPKE and ML-KEM.
    "golang.org/x/crypto/poly1305": _Pkg("poly1305", GoCryptoKind.SYMMETRIC, "one-time MAC"),
    "golang.org/x/crypto/internal/poly1305": _Pkg(
        "poly1305", GoCryptoKind.SYMMETRIC, "one-time MAC"
    ),
    "crypto/internal/hpke": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "hybrid public-key encryption"),
    "crypto/internal/mlkem768": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM-768 KEM"),
    # go1.26 made HPKE public (crypto/hpke) and dropped crypto/internal/hpke;
    # go1.27 added the public crypto/mldsa over fips140/mldsa.
    "crypto/hpke": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "hybrid public-key encryption"),
    "crypto/mldsa": _Pkg("ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA signature"),
    # go1.15-1.19's home of the Ed25519 group arithmetic.
    "crypto/ed25519/internal/edwards25519": _Pkg(
        "ed25519", GoCryptoKind.ASYMMETRIC, "edwards25519 group"
    ),
    # go1.24+: the FIPS 140-3 module, where the algorithms now live — the public
    # packages above shrink to wrappers, and a wrapper a caller does not use is
    # dead-code eliminated while the module's code stays. Every package of the
    # go1.26.8 tree that names an algorithm; the rest (bigmod, subtle, check,
    # alias, nistec as a package) name none, as their pre-1.24 homes did not.
    "crypto/internal/fips140/aes": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES block cipher"),
    "crypto/internal/fips140/sha256": _Pkg("sha-256", GoCryptoKind.HASH_MAC_KDF, "SHA-256 digest"),
    "crypto/internal/fips140/sha512": _Pkg("sha-512", GoCryptoKind.HASH_MAC_KDF, "SHA-512 digest"),
    "crypto/internal/fips140/sha3": _Pkg("sha-3", GoCryptoKind.HASH_MAC_KDF, "SHA-3 digest"),
    "crypto/internal/fips140/hmac": _Pkg("hmac", GoCryptoKind.HASH_MAC_KDF, "HMAC"),
    "crypto/internal/fips140/hkdf": _Pkg("hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF derivation"),
    "crypto/internal/fips140/pbkdf2": _Pkg(
        "pbkdf2", GoCryptoKind.HASH_MAC_KDF, "PBKDF2 derivation"
    ),
    "crypto/internal/fips140/tls12": _Pkg("tls-prf", GoCryptoKind.PROTOCOL, "TLS 1.2 PRF"),
    "crypto/internal/fips140/rsa": _Pkg("rsa", GoCryptoKind.ASYMMETRIC, "RSA operation"),
    "crypto/internal/fips140/ecdsa": _Pkg("ecdsa", GoCryptoKind.ASYMMETRIC, "ECDSA signature"),
    "crypto/internal/fips140/ecdh": _Pkg("ecdh", GoCryptoKind.ASYMMETRIC, "ECDH key agreement"),
    "crypto/internal/fips140/ed25519": _Pkg(
        "ed25519", GoCryptoKind.ASYMMETRIC, "Ed25519 signature"
    ),
    "crypto/internal/fips140/edwards25519": _Pkg(
        "ed25519", GoCryptoKind.ASYMMETRIC, "edwards25519 group"
    ),
    # drbg/rand.go: the CTR_DRBG crypto/rand reads from in FIPS mode.
    "crypto/internal/fips140/drbg": _Pkg("csprng", GoCryptoKind.RANDOM, "SP 800-90A CTR_DRBG"),
    **{
        # Third-party libraries, by package. Major-version suffixes (`/v2`) are
        # matched without them (`_unversioned`). Paths checked against each
        # repository's tree on 2026-10-29. A library's own sub-packages that
        # are not listed here are not reported as unrecognised either.
        # --- cloudflare/circl: post-quantum and modern curves. -------------
        **{
            f"github.com/cloudflare/circl/{path}": pkg
            for path, pkg in {
                "dh/x25519": _Pkg("curve25519", GoCryptoKind.ASYMMETRIC, "X25519 key agreement"),
                "dh/x448": _Pkg("x448", GoCryptoKind.ASYMMETRIC, "X448 key agreement"),
                "dh/curve4q": _Pkg("fourq", GoCryptoKind.ASYMMETRIC, "FourQ key agreement"),
                "dh/sidh": _Pkg("sidh", GoCryptoKind.POST_QUANTUM, "SIDH key agreement (broken)"),
                "dh/csidh": _Pkg("csidh", GoCryptoKind.POST_QUANTUM, "CSIDH key agreement"),
                "ecc/p384": _Pkg("secp384r1", GoCryptoKind.ASYMMETRIC, "P-384 arithmetic"),
                "ecc/fourq": _Pkg("fourq", GoCryptoKind.ASYMMETRIC, "FourQ curve"),
                "ecc/goldilocks": _Pkg("ed448", GoCryptoKind.ASYMMETRIC, "Ed448 group"),
                "ecc/bls12381": _Pkg("bls12-381", GoCryptoKind.ASYMMETRIC, "BLS12-381 pairing"),
                "hpke": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "hybrid public-key encryption"),
                "kem/hybrid": _Pkg(
                    "ml-kem", GoCryptoKind.POST_QUANTUM, "hybrid KEM (X25519/P-256 + Kyber/ML-KEM)"
                ),
                "kem/xwing": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "X-Wing hybrid KEM"),
                "kem/kyber/kyber512": _Pkg("kyber", GoCryptoKind.POST_QUANTUM, "Kyber512 KEM"),
                "kem/kyber/kyber768": _Pkg("kyber", GoCryptoKind.POST_QUANTUM, "Kyber768 KEM"),
                "kem/kyber/kyber1024": _Pkg("kyber", GoCryptoKind.POST_QUANTUM, "Kyber1024 KEM"),
                "pke/kyber/kyber512": _Pkg("kyber", GoCryptoKind.POST_QUANTUM, "Kyber512 PKE"),
                "pke/kyber/kyber768": _Pkg("kyber", GoCryptoKind.POST_QUANTUM, "Kyber768 PKE"),
                "pke/kyber/kyber1024": _Pkg("kyber", GoCryptoKind.POST_QUANTUM, "Kyber1024 PKE"),
                "kem/mlkem/mlkem512": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM-512 KEM"),
                "kem/mlkem/mlkem768": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM-768 KEM"),
                "kem/mlkem/mlkem1024": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM-1024 KEM"),
                "kem/frodo/frodo640shake": _Pkg(
                    "frodokem", GoCryptoKind.POST_QUANTUM, "FrodoKEM-640-SHAKE"
                ),
                "kem/sike/sikep434": _Pkg("sike", GoCryptoKind.POST_QUANTUM, "SIKEp434 (broken)"),
                "kem/sike/sikep503": _Pkg("sike", GoCryptoKind.POST_QUANTUM, "SIKEp503 (broken)"),
                "kem/sike/sikep751": _Pkg("sike", GoCryptoKind.POST_QUANTUM, "SIKEp751 (broken)"),
                "sign/dilithium/mode2": _Pkg(
                    "dilithium", GoCryptoKind.POST_QUANTUM, "Dilithium2 signature"
                ),
                "sign/dilithium/mode3": _Pkg(
                    "dilithium", GoCryptoKind.POST_QUANTUM, "Dilithium3 signature"
                ),
                "sign/dilithium/mode5": _Pkg(
                    "dilithium", GoCryptoKind.POST_QUANTUM, "Dilithium5 signature"
                ),
                "sign/eddilithium2": _Pkg(
                    "dilithium", GoCryptoKind.POST_QUANTUM, "Ed25519 + Dilithium2 signature"
                ),
                "sign/eddilithium3": _Pkg(
                    "dilithium", GoCryptoKind.POST_QUANTUM, "Ed448 + Dilithium3 signature"
                ),
                "sign/mldsa/mldsa44": _Pkg(
                    "ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA-44 signature"
                ),
                "sign/mldsa/mldsa65": _Pkg(
                    "ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA-65 signature"
                ),
                "sign/mldsa/mldsa87": _Pkg(
                    "ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA-87 signature"
                ),
                "sign/slhdsa": _Pkg("slh-dsa", GoCryptoKind.POST_QUANTUM, "SLH-DSA signature"),
                "sign/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
                "sign/ed448": _Pkg("ed448", GoCryptoKind.ASYMMETRIC, "Ed448 signature"),
                "sign/bls": _Pkg("bls", GoCryptoKind.ASYMMETRIC, "BLS signature"),
                "blindsign/blindrsa": _Pkg("rsa", GoCryptoKind.ASYMMETRIC, "blind RSA signature"),
                "blindsign/blindrsa/partiallyblindrsa": _Pkg(
                    "rsa", GoCryptoKind.ASYMMETRIC, "partially blind RSA signature"
                ),
                "tss/rsa": _Pkg("rsa", GoCryptoKind.ASYMMETRIC, "threshold RSA signature"),
                "abe/cpabe/tkn20": _Pkg(
                    "cp-abe", GoCryptoKind.ASYMMETRIC, "attribute-based encryption (pairing)"
                ),
                "oprf": _Pkg("oprf", GoCryptoKind.ASYMMETRIC, "oblivious PRF (elliptic curve)"),
                "cipher/ascon": _Pkg("ascon", GoCryptoKind.SYMMETRIC, "Ascon AEAD"),
                "xof/k12": _Pkg("kangarootwelve", GoCryptoKind.HASH_MAC_KDF, "KangarooTwelve XOF"),
                "internal/sha3": _Pkg("sha-3", GoCryptoKind.HASH_MAC_KDF, "SHA-3 / SHAKE"),
            }.items()
        },
        # --- Chinese national standards (SM2/SM3/SM4/SM9, ZUC). -------------
        "github.com/tjfoc/gmsm/sm2": _Pkg(
            "sm2", GoCryptoKind.ASYMMETRIC, "SM2 signature/encryption"
        ),
        "github.com/tjfoc/gmsm/sm3": _Pkg("sm3", GoCryptoKind.HASH_MAC_KDF, "SM3 digest"),
        "github.com/tjfoc/gmsm/sm4": _Pkg("sm4", GoCryptoKind.SYMMETRIC, "SM4 block cipher"),
        "github.com/tjfoc/gmsm/x509": _Pkg(
            "x.509", GoCryptoKind.PROTOCOL, "SM2 X.509 certificates"
        ),
        "github.com/tjfoc/gmsm/gmtls": _Pkg("tlcp", GoCryptoKind.PROTOCOL, "GM/T TLS (TLCP)"),
        "github.com/tjfoc/gmsm/pkcs12": _Pkg("pkcs12", GoCryptoKind.PROTOCOL, "PKCS #12 key store"),
        **{
            f"github.com/emmansun/gmsm/{path}": pkg
            for path, pkg in {
                "sm2": _Pkg("sm2", GoCryptoKind.ASYMMETRIC, "SM2 signature/encryption"),
                "sm2/sm2ec": _Pkg("sm2", GoCryptoKind.ASYMMETRIC, "SM2 curve"),
                "internal/sm2": _Pkg("sm2", GoCryptoKind.ASYMMETRIC, "SM2 signature/encryption"),
                "internal/sm2ec": _Pkg("sm2", GoCryptoKind.ASYMMETRIC, "SM2 curve"),
                "ecdh": _Pkg("sm2", GoCryptoKind.ASYMMETRIC, "SM2 key agreement"),
                "sm3": _Pkg("sm3", GoCryptoKind.HASH_MAC_KDF, "SM3 digest"),
                "internal/sm3": _Pkg("sm3", GoCryptoKind.HASH_MAC_KDF, "SM3 digest"),
                "kdf": _Pkg("sm3", GoCryptoKind.HASH_MAC_KDF, "SM3-based KDF"),
                "sm4": _Pkg("sm4", GoCryptoKind.SYMMETRIC, "SM4 block cipher"),
                "internal/sm4": _Pkg("sm4", GoCryptoKind.SYMMETRIC, "SM4 block cipher"),
                "sm9": _Pkg("sm9", GoCryptoKind.ASYMMETRIC, "SM9 identity-based crypto"),
                "internal/sm9": _Pkg("sm9", GoCryptoKind.ASYMMETRIC, "SM9 identity-based crypto"),
                "zuc": _Pkg("zuc", GoCryptoKind.SYMMETRIC, "ZUC stream cipher"),
                "internal/zuc": _Pkg("zuc", GoCryptoKind.SYMMETRIC, "ZUC stream cipher"),
                "cbcmac": _Pkg("cbc-mac", GoCryptoKind.HASH_MAC_KDF, "CBC-MAC"),
                "mlkem": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM operation"),
                "mldsa": _Pkg("ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA signature"),
                "slhdsa": _Pkg("slh-dsa", GoCryptoKind.POST_QUANTUM, "SLH-DSA signature"),
                "smx509": _Pkg("x.509", GoCryptoKind.PROTOCOL, "SM2 X.509 certificates"),
                "drbg": _Pkg("csprng", GoCryptoKind.RANDOM, "SM3/SM4 DRBG"),
            }.items()
        },
        # --- secp256k1 (Bitcoin, Decred, Ethereum). --------------------------
        "github.com/btcsuite/btcd/btcec": _Pkg("secp256k1", GoCryptoKind.ASYMMETRIC, "secp256k1"),
        "github.com/btcsuite/btcd/btcec/ecdsa": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "ECDSA over secp256k1"
        ),
        "github.com/btcsuite/btcd/btcec/schnorr": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "BIP-340 Schnorr signature"
        ),
        "github.com/btcsuite/btcd/btcec/schnorr/musig2": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "MuSig2 multi-signature"
        ),
        "github.com/decred/dcrd/dcrec/secp256k1": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "secp256k1"
        ),
        "github.com/decred/dcrd/dcrec/secp256k1/ecdsa": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "ECDSA over secp256k1"
        ),
        "github.com/decred/dcrd/dcrec/secp256k1/schnorr": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "Schnorr signature over secp256k1"
        ),
        "github.com/decred/dcrd/dcrec/edwards": _Pkg(
            "ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"
        ),
        "github.com/decred/dcrd/crypto/blake256": _Pkg(
            "blake-256", GoCryptoKind.HASH_MAC_KDF, "BLAKE-256 digest"
        ),
        "github.com/decred/dcrd/crypto/ripemd160": _Pkg(
            "ripemd-160", GoCryptoKind.HASH_MAC_KDF, "RIPEMD-160 digest"
        ),
        "github.com/ethereum/go-ethereum/crypto": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "Ethereum keys and signatures (secp256k1)"
        ),
        "github.com/ethereum/go-ethereum/crypto/secp256k1": _Pkg(
            "secp256k1", GoCryptoKind.ASYMMETRIC, "secp256k1 (libsecp256k1)"
        ),
        "github.com/ethereum/go-ethereum/crypto/secp256r1": _Pkg(
            "secp256r1", GoCryptoKind.ASYMMETRIC, "P-256 signature verification"
        ),
        "github.com/ethereum/go-ethereum/crypto/ecies": _Pkg(
            "ecies", GoCryptoKind.ASYMMETRIC, "ECIES encryption"
        ),
        "github.com/ethereum/go-ethereum/crypto/bn256/cloudflare": _Pkg(
            "bn256", GoCryptoKind.ASYMMETRIC, "BN256 pairing"
        ),
        "github.com/ethereum/go-ethereum/crypto/bn256/google": _Pkg(
            "bn256", GoCryptoKind.ASYMMETRIC, "BN256 pairing"
        ),
        "github.com/ethereum/go-ethereum/crypto/bn256/gnark": _Pkg(
            "bn256", GoCryptoKind.ASYMMETRIC, "BN256 pairing"
        ),
        "github.com/ethereum/go-ethereum/crypto/kzg4844": _Pkg(
            "kzg", GoCryptoKind.ASYMMETRIC, "KZG commitments (BLS12-381)"
        ),
        "github.com/ethereum/go-ethereum/crypto/blake2b": _Pkg(
            "blake2b", GoCryptoKind.HASH_MAC_KDF, "BLAKE2b digest"
        ),
        "github.com/ethereum/go-ethereum/crypto/keccak": _Pkg(
            "keccak", GoCryptoKind.HASH_MAC_KDF, "Keccak-256 digest"
        ),
        "github.com/ethereum/go-ethereum/crypto/signify": _Pkg(
            "ed25519", GoCryptoKind.ASYMMETRIC, "signify signature"
        ),
        # --- OpenPGP (ProtonMail's maintained fork of x/crypto/openpgp). ----
        **{
            f"github.com/ProtonMail/go-crypto/{path}": pkg
            for path, pkg in {
                "openpgp": _Pkg("openpgp", GoCryptoKind.PROTOCOL, "OpenPGP"),
                "openpgp/packet": _Pkg("openpgp", GoCryptoKind.PROTOCOL, "OpenPGP packets"),
                "openpgp/ecdh": _Pkg("ecdh", GoCryptoKind.ASYMMETRIC, "OpenPGP ECDH"),
                "openpgp/ecdsa": _Pkg("ecdsa", GoCryptoKind.ASYMMETRIC, "OpenPGP ECDSA"),
                "openpgp/eddsa": _Pkg("eddsa", GoCryptoKind.ASYMMETRIC, "OpenPGP EdDSA"),
                "openpgp/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
                "openpgp/ed448": _Pkg("ed448", GoCryptoKind.ASYMMETRIC, "Ed448 signature"),
                "openpgp/x25519": _Pkg(
                    "curve25519", GoCryptoKind.ASYMMETRIC, "X25519 key agreement"
                ),
                "openpgp/x448": _Pkg("x448", GoCryptoKind.ASYMMETRIC, "X448 key agreement"),
                "openpgp/elgamal": _Pkg("elgamal", GoCryptoKind.ASYMMETRIC, "ElGamal encryption"),
                "openpgp/mlkem_ecdh": _Pkg(
                    "ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM + ECDH composite"
                ),
                "openpgp/mldsa_eddsa": _Pkg(
                    "ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA + EdDSA composite signature"
                ),
                "openpgp/slhdsa": _Pkg("slh-dsa", GoCryptoKind.POST_QUANTUM, "SLH-DSA signature"),
                "openpgp/s2k": _Pkg("s2k", GoCryptoKind.HASH_MAC_KDF, "OpenPGP string-to-key"),
                "openpgp/aes/keywrap": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES key wrap"),
                "brainpool": _Pkg("brainpool", GoCryptoKind.ASYMMETRIC, "Brainpool curves"),
                "bitcurves": _Pkg("secp256k1", GoCryptoKind.ASYMMETRIC, "Koblitz curves"),
            }.items()
        },
        # --- Others. --------------------------------------------------------
        "github.com/zeebo/blake3": _Pkg("blake3", GoCryptoKind.HASH_MAC_KDF, "BLAKE3 digest"),
        "lukechampine.com/blake3": _Pkg("blake3", GoCryptoKind.HASH_MAC_KDF, "BLAKE3 digest"),
        "github.com/minio/sha256-simd": _Pkg(
            "sha-256", GoCryptoKind.HASH_MAC_KDF, "SHA-256 digest"
        ),
        "filippo.io/edwards25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "edwards25519 group"),
        "filippo.io/age": _Pkg(
            "age", GoCryptoKind.PROTOCOL, "age file encryption (X25519, ChaCha20-Poly1305)"
        ),
        "filippo.io/mlkem768": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM-768 KEM"),
        # --- Found on real programs (2026-10-29: caddy, cosign, gh, rclone, step,
        # terraform, traefik ...) by the unrecognised-package safety net. ------
        "filippo.io/hpke": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "hybrid public-key encryption"),
        "filippo.io/hpke/crypto": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "HPKE KEMs and KDFs"),
        "filippo.io/hpke/crypto/ecdh": _Pkg("ecdh", GoCryptoKind.ASYMMETRIC, "ECDH for HPKE"),
        # JOSE / JWT: the algorithm is the token's `alg`, read at run time; the
        # primitives under it are reported from the standard library.
        "github.com/golang-jwt/jwt": _Pkg("jwt", GoCryptoKind.PROTOCOL, "JSON Web Tokens"),
        "github.com/go-jose/go-jose": _Pkg("jose", GoCryptoKind.PROTOCOL, "JOSE (JWS/JWE)"),
        "github.com/go-jose/go-jose/jwt": _Pkg("jwt", GoCryptoKind.PROTOCOL, "JSON Web Tokens"),
        "github.com/go-jose/go-jose/cipher": _Pkg(
            "aes", GoCryptoKind.SYMMETRIC, "JWE AES-CBC-HMAC and key wrap", mode="cbc"
        ),
        "github.com/lestrrat-go/jwx/jwe": _Pkg("jose", GoCryptoKind.PROTOCOL, "JWE encryption"),
        "github.com/lestrrat-go/jwx/jwe/internal/aescbc": _Pkg(
            "aes", GoCryptoKind.SYMMETRIC, "JWE AES-CBC-HMAC", mode="cbc"
        ),
        "github.com/lestrrat-go/jwx/jwe/internal/concatkdf": _Pkg(
            "concat-kdf", GoCryptoKind.HASH_MAC_KDF, "Concat KDF (ECDH-ES)"
        ),
        "github.com/lestrrat-go/jwx/jwk": _Pkg("jose", GoCryptoKind.PROTOCOL, "JSON Web Keys"),
        "github.com/lestrrat-go/jwx/jws": _Pkg("jose", GoCryptoKind.PROTOCOL, "JWS signatures"),
        "github.com/lestrrat-go/jwx/jwt": _Pkg("jwt", GoCryptoKind.PROTOCOL, "JSON Web Tokens"),
        "github.com/lestrrat-go/jwx/x25519": _Pkg(
            "curve25519", GoCryptoKind.ASYMMETRIC, "X25519 key agreement"
        ),
        "golang.org/x/oauth2/jws": _Pkg("jose", GoCryptoKind.PROTOCOL, "JWS signatures"),
        "golang.org/x/oauth2/jwt": _Pkg("jwt", GoCryptoKind.PROTOCOL, "JWT bearer grant"),
        "cloud.google.com/go/auth/internal/jwt": _Pkg(
            "jwt", GoCryptoKind.PROTOCOL, "JSON Web Tokens"
        ),
        "google.golang.org/grpc/credentials/jwt": _Pkg(
            "jwt", GoCryptoKind.PROTOCOL, "JWT call credentials"
        ),
        "github.com/transip/gotransip/jwt": _Pkg("jwt", GoCryptoKind.PROTOCOL, "JSON Web Tokens"),
        # PKCS #7 / #8 / #12 containers; go-pkcs12 carries its own RC2.
        "github.com/smallstep/pkcs7": _Pkg("pkcs7", GoCryptoKind.PROTOCOL, "PKCS #7 / CMS"),
        "github.com/digitorus/pkcs7": _Pkg("pkcs7", GoCryptoKind.PROTOCOL, "PKCS #7 / CMS"),
        "go.mozilla.org/pkcs7": _Pkg("pkcs7", GoCryptoKind.PROTOCOL, "PKCS #7 / CMS"),
        "github.com/sassoftware/relic/lib/pkcs7": _Pkg(
            "pkcs7", GoCryptoKind.PROTOCOL, "PKCS #7 / CMS"
        ),
        "github.com/youmark/pkcs8": _Pkg("pkcs8", GoCryptoKind.PROTOCOL, "encrypted PKCS #8 keys"),
        "software.sslmate.com/src/go-pkcs12": _Pkg(
            "pkcs12", GoCryptoKind.PROTOCOL, "PKCS #12 key store"
        ),
        "software.sslmate.com/src/go-pkcs12/internal/rc2": _Pkg(
            "rc2", GoCryptoKind.SYMMETRIC, "RC2 (PKCS #12 legacy encryption)"
        ),
        # Forks of crypto/x509 and crypto/tls.
        "github.com/google/certificate-transparency-go/x509": _Pkg(
            "x.509", GoCryptoKind.PROTOCOL, "X.509 certificate handling"
        ),
        "github.com/google/certificate-transparency-go/tls": _Pkg(
            "tls", GoCryptoKind.PROTOCOL, "TLS structures (CT)"
        ),
        "github.com/smallstep/zcrypto/x509": _Pkg(
            "x.509", GoCryptoKind.PROTOCOL, "X.509 certificate handling"
        ),
        "github.com/smallstep/go-attestation/x509": _Pkg(
            "x.509", GoCryptoKind.PROTOCOL, "X.509 certificate handling"
        ),
        # Kerberos and NTLM: legacy primitives a migration inventory must see.
        "github.com/jcmturner/gokrb5/crypto": _Pkg(
            "kerberos", GoCryptoKind.PROTOCOL, "Kerberos encryption types"
        ),
        "github.com/jcmturner/gokrb5/crypto/rfc3962": _Pkg(
            "aes", GoCryptoKind.SYMMETRIC, "Kerberos AES-CTS (aes256-cts-hmac-sha1-96)"
        ),
        "github.com/jcmturner/gokrb5/crypto/rfc4757": _Pkg(
            "rc4", GoCryptoKind.SYMMETRIC, "Kerberos RC4-HMAC"
        ),
        "github.com/jcmturner/gokrb5/crypto/rfc8009": _Pkg(
            "aes", GoCryptoKind.SYMMETRIC, "Kerberos AES-SHA2 (aes256-cts-hmac-sha384-192)"
        ),
        "github.com/jcmturner/gofork/x/crypto/pbkdf2": _Pkg(
            "pbkdf2", GoCryptoKind.HASH_MAC_KDF, "PBKDF2 derivation"
        ),
        "github.com/Azure/go-ntlmssp/internal/md4": _Pkg(
            "md4", GoCryptoKind.HASH_MAC_KDF, "MD4 digest (NTLM)"
        ),
        # Others.
        "github.com/aws/aws-sdk-go-v2/internal/v4a/internal/crypto": _Pkg(
            "ecdsa", GoCryptoKind.ASYMMETRIC, "AWS SigV4a signing (ECDSA P-256)"
        ),
        "github.com/minio/md5-simd": _Pkg("md5", GoCryptoKind.HASH_MAC_KDF, "MD5 digest"),
        "github.com/jedisct1/go-minisign": _Pkg(
            "ed25519", GoCryptoKind.ASYMMETRIC, "minisign signature"
        ),
        "aead.dev/minisign": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "minisign signature"),
        "github.com/ProtonMail/bcrypt": _Pkg("bcrypt", GoCryptoKind.HASH_MAC_KDF, "bcrypt"),
        "github.com/ProtonMail/gopenpgp/crypto": _Pkg("openpgp", GoCryptoKind.PROTOCOL, "OpenPGP"),
        "github.com/elithrar/simple-scrypt": _Pkg(
            "scrypt", GoCryptoKind.HASH_MAC_KDF, "scrypt derivation"
        ),
        "github.com/cloudsoda/go-smb2/internal/crypto/ccm": _Pkg(
            "aes", GoCryptoKind.SYMMETRIC, "AES-CCM (SMB 3)"
        ),
        "github.com/cloudsoda/go-smb2/internal/crypto/cmac": _Pkg(
            "aes-cmac", GoCryptoKind.HASH_MAC_KDF, "AES-CMAC (SMB 3)"
        ),
        "github.com/slackhq/nebula/cert/p256": _Pkg(
            "secp256r1", GoCryptoKind.ASYMMETRIC, "P-256 certificates (Nebula)"
        ),
        "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/signer/hkdf": _Pkg(
            "hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF derivation"
        ),
        "github.com/xanzy/ssh-agent": _Pkg("ssh", GoCryptoKind.PROTOCOL, "SSH agent client"),
        "go.step.sm/crypto/x25519": _Pkg(
            "curve25519", GoCryptoKind.ASYMMETRIC, "X25519 key agreement"
        ),
        "go.step.sm/crypto/mldsa": _Pkg("ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA signature"),
        "go.step.sm/crypto/jose": _Pkg("jose", GoCryptoKind.PROTOCOL, "JOSE (JWS/JWE)"),
        "go.step.sm/crypto/internal/bcrypt_pbkdf": _Pkg(
            "bcrypt", GoCryptoKind.HASH_MAC_KDF, "bcrypt_pbkdf (OpenSSH keys)"
        ),
        "go.step.sm/crypto/tpm": _Pkg("tpm", GoCryptoKind.PROTOCOL, "TPM 2.0 keys and attestation"),
        "github.com/sigstore/rekor/pkg/pki/x509": _Pkg(
            "x.509", GoCryptoKind.PROTOCOL, "X.509 signatures (Rekor)"
        ),
        "github.com/sigstore/rekor/pkg/pki/pgp": _Pkg(
            "openpgp", GoCryptoKind.PROTOCOL, "OpenPGP signatures (Rekor)"
        ),
        "github.com/sigstore/rekor/pkg/pki/minisign": _Pkg(
            "ed25519", GoCryptoKind.ASYMMETRIC, "minisign signatures (Rekor)"
        ),
        "github.com/sigstore/rekor/pkg/pki/ssh": _Pkg(
            "ssh", GoCryptoKind.PROTOCOL, "SSH signatures (Rekor)"
        ),
        "github.com/sigstore/rekor/pkg/pki/pkcs7": _Pkg(
            "pkcs7", GoCryptoKind.PROTOCOL, "PKCS #7 signatures (Rekor)"
        ),
        # --- Tink (tink-crypto/tink-go/v2): one package per key type. The
        # keyset says which are used at run time; a linked package can be.
        **{
            f"github.com/tink-crypto/tink-go/{path}": pkg
            for path, pkg in {
                "aead/aesgcm": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES-GCM AEAD", mode="gcm"),
                "aead/aesctrhmac": _Pkg(
                    "aes", GoCryptoKind.SYMMETRIC, "AES-CTR-HMAC AEAD", mode="ctr"
                ),
                "aead/aesgcmsiv": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES-GCM-SIV AEAD"),
                "aead/xaesgcm": _Pkg("aes", GoCryptoKind.SYMMETRIC, "X-AES-GCM AEAD", mode="gcm"),
                "aead/chacha20poly1305": _Pkg(
                    "chacha20-poly1305", GoCryptoKind.SYMMETRIC, "AEAD construction"
                ),
                "aead/xchacha20poly1305": _Pkg(
                    "xchacha20-poly1305", GoCryptoKind.SYMMETRIC, "AEAD construction"
                ),
                "daead/aessiv": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES-SIV deterministic AEAD"),
                "streamingaead/aesgcmhkdf": _Pkg(
                    "aes", GoCryptoKind.SYMMETRIC, "AES-GCM-HKDF streaming AEAD", mode="gcm"
                ),
                "streamingaead/aesctrhmac": _Pkg(
                    "aes", GoCryptoKind.SYMMETRIC, "AES-CTR-HMAC streaming AEAD", mode="ctr"
                ),
                "mac/hmac": _Pkg("hmac", GoCryptoKind.HASH_MAC_KDF, "HMAC"),
                "internal/mac/hmac": _Pkg("hmac", GoCryptoKind.HASH_MAC_KDF, "HMAC"),
                "mac/aescmac": _Pkg("aes-cmac", GoCryptoKind.HASH_MAC_KDF, "AES-CMAC"),
                "internal/mac/aescmac": _Pkg("aes-cmac", GoCryptoKind.HASH_MAC_KDF, "AES-CMAC"),
                "prf/hkdfprf": _Pkg("hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF PRF"),
                "prf/hmacprf": _Pkg("hmac", GoCryptoKind.HASH_MAC_KDF, "HMAC PRF"),
                "prf/aescmacprf": _Pkg("aes-cmac", GoCryptoKind.HASH_MAC_KDF, "AES-CMAC PRF"),
                "signature/ecdsa": _Pkg("ecdsa", GoCryptoKind.ASYMMETRIC, "ECDSA signature"),
                "signature/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
                "signature/rsassapkcs1": _Pkg(
                    "rsa", GoCryptoKind.ASYMMETRIC, "RSASSA-PKCS1-v1_5 signature"
                ),
                "signature/rsassapss": _Pkg("rsa", GoCryptoKind.ASYMMETRIC, "RSASSA-PSS signature"),
                "signature/mldsa": _Pkg("ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA signature"),
                "signature/slhdsa": _Pkg("slh-dsa", GoCryptoKind.POST_QUANTUM, "SLH-DSA signature"),
                "hybrid/hpke": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "HPKE hybrid encryption"),
                "hybrid/ecies": _Pkg("ecies", GoCryptoKind.ASYMMETRIC, "ECIES hybrid encryption"),
                "jwt": _Pkg("jwt", GoCryptoKind.PROTOCOL, "JSON Web Tokens"),
            }.items()
        },
        "github.com/open-quantum-safe/liboqs-go/oqs": _Pkg(
            "liboqs", GoCryptoKind.POST_QUANTUM, "liboqs binding (algorithm chosen at run time)"
        ),
    },
}

# The other half of the policy: crypto packages that deliberately name no
# algorithm, so map to nothing. Kept as data rather than left implicit so that
# a package Go adds or moves is neither silently mapped nor silently ignored —
# the corpus test fails on any crypto package in neither table. Function-level
# facts in some of these (`crypto/elliptic.P256`) are `_FUNCTIONS`' to map.
_NAMES_NO_ALGORITHM: frozenset[str] = frozenset(
    {
        "crypto",  # the crypto.Hash registry: every hash's name, none's code
        "crypto/cipher",  # modes over any Block; bound to a cipher in _FUNCTIONS
        "crypto/elliptic",
        "crypto/subtle",
        "crypto/fips140",
        "crypto/boring",
        "crypto/x509/pkix",
        "crypto/tls/fipsonly",
        "crypto/tls/internal/fips140tls",
        "crypto/internal/alias",
        "crypto/internal/bigmod",
        "crypto/internal/boring",
        "crypto/internal/boring/bbig",
        "crypto/internal/boring/bcache",
        "crypto/internal/boring/fipstls",
        "crypto/internal/boring/sig",
        "crypto/internal/constanttime",
        "crypto/internal/edwards25519/field",
        "crypto/ed25519/internal/edwards25519/field",
        "crypto/elliptic/internal/fiat",
        "crypto/elliptic/internal/nistec",
        "crypto/internal/subtle",
        "golang.org/x/crypto/curve25519/internal/field",
        "crypto/internal/entropy",
        "crypto/internal/entropy/v1.0.0",
        "crypto/internal/fips140",
        "crypto/internal/fips140/alias",
        "crypto/internal/fips140/bigmod",
        "crypto/internal/fips140/check",
        "crypto/internal/fips140/edwards25519/field",
        "crypto/internal/fips140/nistec",
        "crypto/internal/fips140/nistec/fiat",
        "crypto/internal/fips140/subtle",
        # Key schedules built from HKDF and the session hash, both named above.
        "crypto/internal/fips140/tls13",
        "crypto/internal/fips140/ssh",
        "crypto/internal/fips140cache",
        "crypto/internal/fips140deps/byteorder",
        "crypto/internal/fips140deps/cpu",
        "crypto/internal/fips140deps/godebug",
        "crypto/internal/fips140deps/time",
        "crypto/internal/fips140hash",
        "crypto/internal/fips140only",
        "crypto/internal/impl",
        "crypto/internal/nistec",
        "crypto/internal/nistec/fiat",
        "crypto/internal/rand",
        "crypto/internal/randutil",
        "crypto/internal/sysrand",
        "crypto/x509/internal/macos",
        "golang.org/x/crypto/cryptobyte",
        "golang.org/x/crypto/cryptobyte/asn1",
        "golang.org/x/crypto/internal/alias",
        "golang.org/x/crypto/internal/subtle",
        # Third-party: modes over any block cipher (as crypto/cipher), and a
        # library's plumbing; the algorithms are its mapped packages.
        "github.com/ProtonMail/go-crypto/eax",
        "github.com/ProtonMail/go-crypto/ocb",
        "github.com/ProtonMail/go-crypto/internal/byteutil",
        "github.com/tink-crypto/tink-go/core",
        "github.com/tink-crypto/tink-go/keyset",
        "github.com/tink-crypto/tink-go/monitoring",
        "github.com/tink-crypto/tink-go/proto",  # key-type messages, not code
        "github.com/tink-crypto/tink-go/secretdata",
        "github.com/tink-crypto/tink-go/subtle",
        # Wrappers over the standard library (whose packages report the algorithms),
        # configuration types, and parsers; found on real programs 2026-10-29.
        "github.com/go-jose/go-jose/json",
        "github.com/go-jose/go-jose/cryptosigner",
        "golang.org/x/crypto/x509roots/fallback",  # a root certificate bundle
        "github.com/google/certificate-transparency-go/x509/pkix",
        "go.step.sm/crypto/fingerprint",
        "go.step.sm/crypto/fipsutil",
        "go.step.sm/crypto/keyutil",
        "go.step.sm/crypto/kms",
        "go.step.sm/crypto/pemutil",
        "go.step.sm/crypto/randutil",
        "go.step.sm/crypto/sshutil",
        "go.step.sm/crypto/tlsutil",
        "go.step.sm/crypto/x509util",
        "github.com/kevinburke/ssh_config",
        "github.com/docker/cli/cli/connhelper/ssh",  # runs the ssh binary
        "github.com/go-git/go-git/plumbing/transport/ssh",  # over x/crypto/ssh
        "github.com/microsoft/dev-tunnels/go/tunnels/ssh",  # over x/crypto/ssh
        "github.com/pkg/sftp",  # over x/crypto/ssh
        "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls",
        "google.golang.org/grpc/credentials/tls/certprovider",
        "cuelang.org/go/pkg/crypto",  # CUE builtins over crypto/*
        "github.com/cli/go-gh/pkg/ssh",
    }
)

_NIST_CURVES = {"224": "p-224", "256": "secp256r1", "384": "secp384r1", "521": "secp521r1"}

# Facts only a function name carries: which RSA scheme, which SHA-2
# truncation, which TLS PRF, which mode AES runs in. Exact standard-library
# names, receivers written without gc's `(*T)` pointer marker so one key serves
# gc and gccgo; a name matches when it is the key or a closure/method under it
# (`crypto/tls.prf12.func1`).
#
# Modes are entered only where the code binds them to AES. `cipher.NewCBC
# Encrypter` and `cipher.NewGCM` accept any `cipher.Block` — crypto/tls hands
# them 3DES as well as AES — so their names prove a mode over *some* cipher,
# which CycloneDX cannot express (its registry spells modes only as part of a
# cipher: `AES-CBC`). The AES package's own constructors can.
_FUNCTIONS: dict[str, _Pkg] = {
    # go1.15-1.23 crypto/aes: aes_gcm.go (amd64, arm64), cbc_s390x.go /
    # cbc_ppc64x.go, ctr_s390x.go — AES's hardware paths for each mode.
    "crypto/aes.aesCipherGCM.NewGCM": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-GCM AEAD", mode="gcm"
    ),
    "crypto/aes.aesCipherAsm.NewGCM": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-GCM AEAD", mode="gcm"
    ),
    "crypto/aes.aesCipherAsm.NewCBCEncrypter": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-CBC encryption", mode="cbc"
    ),
    "crypto/aes.aesCipherAsm.NewCBCDecrypter": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-CBC decryption", mode="cbc"
    ),
    "crypto/aes.aesCipherAsm.NewCTR": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-CTR stream", mode="ctr"
    ),
    # crypto/tls cipher_suites.go (go1.18 through go1.26): each record cipher
    # builds its mode over one named block cipher — cipherAES and cipher3DES
    # CBC, aeadAESGCM and aeadAESGCMTLS13 GCM over AES.
    "crypto/tls.cipherAES": _Pkg("aes", GoCryptoKind.SYMMETRIC, "TLS AES-CBC records", mode="cbc"),
    "crypto/tls.aeadAESGCM": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "TLS 1.2 AES-GCM records", mode="gcm"
    ),
    "crypto/tls.aeadAESGCMTLS13": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "TLS 1.3 AES-GCM records", mode="gcm"
    ),
    "crypto/tls.cipher3DES": _Pkg(
        "3des", GoCryptoKind.SYMMETRIC, "TLS 3DES-CBC records", mode="cbc"
    ),
    # go1.24+: crypto/internal/fips140/aes cbc.go and ctr.go.
    "crypto/internal/fips140/aes.NewCBCEncrypter": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-CBC encryption", mode="cbc"
    ),
    "crypto/internal/fips140/aes.NewCBCDecrypter": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-CBC decryption", mode="cbc"
    ),
    "crypto/internal/fips140/aes.NewCTR": _Pkg(
        "aes", GoCryptoKind.SYMMETRIC, "AES-CTR stream", mode="ctr"
    ),
    # The curve constructors name their curve exactly, where the packages
    # around them (crypto/elliptic, crypto/internal/nistec) name none.
    "crypto/elliptic.P224": _Pkg("p-224", GoCryptoKind.ASYMMETRIC, "NIST P-224 curve"),
    "crypto/elliptic.P256": _Pkg("secp256r1", GoCryptoKind.ASYMMETRIC, "NIST P-256 curve"),
    "crypto/elliptic.P384": _Pkg("secp384r1", GoCryptoKind.ASYMMETRIC, "NIST P-384 curve"),
    "crypto/elliptic.P521": _Pkg("secp521r1", GoCryptoKind.ASYMMETRIC, "NIST P-521 curve"),
    "crypto/ecdh.P256": _Pkg("secp256r1", GoCryptoKind.ASYMMETRIC, "NIST P-256 curve"),
    "crypto/ecdh.P384": _Pkg("secp384r1", GoCryptoKind.ASYMMETRIC, "NIST P-384 curve"),
    "crypto/ecdh.P521": _Pkg("secp521r1", GoCryptoKind.ASYMMETRIC, "NIST P-521 curve"),
    # nistec's point constructors in each of its homes, with the curves each
    # home's source defines (go1.18-1.19 had no P-256 there).
    **{
        f"{package}.NewP{bits}Point": _Pkg(
            _NIST_CURVES[bits], GoCryptoKind.ASYMMETRIC, f"NIST P-{bits} curve"
        )
        for package, curves in (
            ("crypto/elliptic/internal/nistec", ("224", "384", "521")),
            ("crypto/internal/nistec", ("224", "256", "384", "521")),
            ("crypto/internal/fips140/nistec", ("224", "256", "384", "521")),
        )
        for bits in curves
    },
    "crypto/rsa.EncryptOAEP": _Pkg("rsa-oaep", GoCryptoKind.ASYMMETRIC, "RSA-OAEP encryption"),
    "crypto/rsa.DecryptOAEP": _Pkg("rsa-oaep", GoCryptoKind.ASYMMETRIC, "RSA-OAEP decryption"),
    "crypto/rsa.SignPSS": _Pkg("rsa-pss", GoCryptoKind.ASYMMETRIC, "RSA-PSS signature"),
    "crypto/rsa.VerifyPSS": _Pkg("rsa-pss", GoCryptoKind.ASYMMETRIC, "RSA-PSS verification"),
    "crypto/sha256.New224": _Pkg("sha-224", GoCryptoKind.HASH_MAC_KDF, "SHA-224 digest"),
    "crypto/sha256.Sum224": _Pkg("sha-224", GoCryptoKind.HASH_MAC_KDF, "SHA-224 digest"),
    "crypto/sha512.New384": _Pkg("sha-384", GoCryptoKind.HASH_MAC_KDF, "SHA-384 digest"),
    "crypto/sha512.Sum384": _Pkg("sha-384", GoCryptoKind.HASH_MAC_KDF, "SHA-384 digest"),
    "crypto/sha512.New512_224": _Pkg(
        "sha-512/224", GoCryptoKind.HASH_MAC_KDF, "SHA-512/224 digest"
    ),
    "crypto/sha512.Sum512_224": _Pkg(
        "sha-512/224", GoCryptoKind.HASH_MAC_KDF, "SHA-512/224 digest"
    ),
    "crypto/sha512.New512_256": _Pkg(
        "sha-512/256", GoCryptoKind.HASH_MAC_KDF, "SHA-512/256 digest"
    ),
    "crypto/sha512.Sum512_256": _Pkg(
        "sha-512/256", GoCryptoKind.HASH_MAC_KDF, "SHA-512/256 digest"
    ),
    "crypto/des.NewTripleDESCipher": _Pkg("3des", GoCryptoKind.SYMMETRIC, "3DES block cipher"),
    "crypto/tls.prf10": _Pkg("tls-prf", GoCryptoKind.PROTOCOL, "TLS 1.0/1.1 PRF"),
    "crypto/tls.prf12": _Pkg("tls-prf", GoCryptoKind.PROTOCOL, "TLS 1.2 PRF"),
    "golang.org/x/crypto/chacha20poly1305.NewX": _Pkg(
        "xchacha20", GoCryptoKind.SYMMETRIC, "XChaCha20-Poly1305 AEAD"
    ),
    "golang.org/x/crypto/sha3.NewShake128": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE128 XOF"
    ),
    "golang.org/x/crypto/sha3.NewShake256": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE256 XOF"
    ),
    "crypto/sha3.NewSHAKE128": _Pkg("shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE128 XOF"),
    "crypto/sha3.NewSHAKE256": _Pkg("shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE256 XOF"),
    # go1.24+ fips140/sha3 shake.go: SHAKE and cSHAKE (SP 800-185) constructors.
    "crypto/internal/fips140/sha3.NewShake128": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE128 XOF"
    ),
    "crypto/internal/fips140/sha3.NewShake256": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE256 XOF"
    ),
    "crypto/internal/fips140/sha3.NewCShake128": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "cSHAKE128 XOF"
    ),
    "crypto/internal/fips140/sha3.NewCShake256": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "cSHAKE256 XOF"
    ),
}

# Go modules are vendored by copying the tree under `<module>/vendor/`, so the
# same package shows up as e.g.
# `github.com/docker/cli/vendor/golang.org/x/crypto/ssh.NewClient`.
# Normalising to the upstream path is what makes one table entry cover both.
# The standard library vendors x/crypto with no module prefix at all
# (`vendor/golang.org/x/crypto/hkdf.Extract`), so the prefix is optional — a
# required one hid crypto/tls's HKDF, Poly1305 and ChaCha20-Poly1305.
_VENDOR = re.compile(r"^(?:.*?/)?vendor/")
# cmd/internal/objabi.PathToPrefix: the linker writes an import path into a
# symbol name with `.` after the last `/`, `%`, `"`, spaces and non-ASCII as
# %xx — `crypto/internal/entropy/v1.0.0` is `.../v1%2e0%2e0.Seed`. `%` is
# escaped too, so undoing it is exact.
_PATH_ESCAPE = re.compile(r"%([0-9a-fA-F]{2})")


def import_path_form(name: str) -> str:
    """Function name with its package as an import path: vendoring removed, `%xx` unescaped."""
    return _PATH_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), _VENDOR.sub("", name))


@dataclass(frozen=True)
class GoPclntabHeader:
    offset: int
    go_version: str
    ptr_size: int
    little_endian: bool
    nfunc: int
    funcname_start: int
    funcname_end: int
    pcln_offset: int
    """Offset of ``functab`` from the header — the entry point for address
    recovery (:func:`build_function_index`)."""
    text_start: int | None
    """Base address ``functab`` entry offsets are relative to, on go1.18+.

    ``None`` on go1.16/1.17, where ``functab`` stores absolute addresses and no
    base is needed, and also on any build that leaves the reserved slot empty —
    see :func:`build_function_index` for what that costs.
    """


@dataclass(frozen=True)
class GoFunction:
    """One recovered function: where it starts and what it is called."""

    address: int
    name: str


@dataclass(frozen=True)
class GoFunctionIndex:
    """All functions sorted by address, for address -> name lookup.

    Lets other producers name a code address in a stripped Go binary.
    Check `addresses_are_absolute` before comparing with external addresses;
    relative offsets would give a wrong name.
    """

    functions: tuple[GoFunction, ...]
    addresses_are_absolute: bool
    text_end: int
    """Address just past the last function, from ``functab``'s trailing
    sentinel entry — the upper bound that stops :meth:`function_at` attributing
    an address beyond the text segment to the final function."""

    addresses: tuple[int, ...]
    """``functions``' addresses, precomputed so :meth:`function_at` can bisect
    without rebuilding the key list on every call — this gets called once per
    hit, not once per binary."""

    def function_at(self, address: int) -> GoFunction | None:
        """The function containing `address`, or `None` (binary search over sorted `functab`)."""
        if not self.functions or address < self.addresses[0] or address >= self.text_end:
            return None
        index = bisect.bisect_right(self.addresses, address) - 1
        return self.functions[index] if index >= 0 else None


class GoNameSource(Enum):
    """Which table a binary's Go names came from."""

    PCLNTAB = "pclntab"
    """gc's ``funcnametab``: every function, surviving ``-s -w``."""

    GCCGO_SYMBOLS = "gccgo-symbols"
    """gccgo's mangled ELF symbols, defined or imported from ``libgo.so``."""

    GCCGO_PACKAGES = "gccgo-packages"
    """gccgo's package list — ``.go_export`` headers, which survive ``-s``, and
    the ``PKGPATH..import`` initialisers a program references for every package
    it transitively imports. Packages only, no function names."""


@dataclass(frozen=True)
class GoNames:
    """The Go names one binary carries, from whichever table its compiler wrote."""

    functions: tuple[str, ...]
    """Function names as the toolchain spells them — gc writes a pointer
    receiver as ``crypto/tls.(*Conn).Read``, gccgo as ``crypto/tls.Conn.Read``."""

    function_source: GoNameSource
    packages: tuple[str, ...] = ()
    """Packages known to be linked or imported with no function name to show
    for it: gccgo's export data, which outlives a stripped symbol table, and
    its package initialisers, which a `libgo.so` program imports by name."""

    pclntab: GoPclntabHeader | None = None

    def links(self, name: str) -> bool:
        """True if `name` (package, function or type) is linked in.

        Receivers compare without gc's `(*T)` marker, which gccgo omits."""
        if name in self.packages:
            return True
        prefix = name + "."
        return any(
            canonical == name or canonical.startswith(prefix)
            for canonical in (_POINTER_RECEIVER.sub(r"\1", f) for f in self.functions)
        )


# gc's method-name spelling for a pointer receiver: `pkg.(*T).M`.
_POINTER_RECEIVER = re.compile(r"\(\*([^()]+)\)")


@dataclass(frozen=True)
class GoSymbolHit:
    """One crypto package (or `_FUNCTIONS` entry) found in the Go names.

    `function` is the first name seen (used for `Location.function`);
    `function_count` is the total. Packages known only from gccgo's package list
    have no function and a count of 0.
    """

    package: str
    registry_ref: str
    kind: GoCryptoKind
    operation: str
    function: str | None
    function_count: int
    source: GoNameSource
    offset: int | None
    """The ``pclntab`` header's file offset; ``None`` for gccgo names, which
    come from symbol tables rather than one place in the file."""

    mode: str | None = None
    """The block-cipher mode the matched code binds to ``registry_ref``."""

    address: int | None = None
    """Entry address of :attr:`function`, when ``functab`` yielded absolute
    addresses. ``None`` when the index could not be built, or when it produced
    only text-relative offsets — reporting a relative offset in a field that
    reads as an address is worse than reporting nothing."""


def _plausible_name_table(data: bytes, start: int, end: int) -> bool:
    """True if the name table starts with NUL-terminated printable names.

    A misparsed header points outside the buffer or into code.
    """
    if not (0 < start < end <= len(data)):
        return False
    if end - start < 64:
        return False
    sample = [n for n in data[start : min(end, start + 512)].split(b"\x00") if n][:8]
    if len(sample) < 4:
        return False
    return sum(1 for n in sample if _GO_NAME.match(n)) >= len(sample) - 1


def find_pclntab(data: bytes) -> GoPclntabHeader | None:
    """Find and decode the `pcHeader`, or `None` if not a readable Go binary.

    Scans for the magic, since the section name varies (`.gopclntab`,
    `.data.rel.ro.gopclntab`, none on PE). Candidates need `pad1 == pad2 == 0`,
    valid `minLC`/`ptrSize`, and a plausible name table.
    """
    for magic, (version, has_reserved_slot) in _FORMATS.items():
        for little_endian in (True, False):
            endian = "<" if little_endian else ">"
            needle = struct.pack(endian + "I", magic)
            search_from = 0
            while True:
                offset = data.find(needle, search_from)
                if offset < 0:
                    break
                search_from = offset + 1
                header = _decode_header(
                    data, offset, endian, little_endian, version, has_reserved_slot
                )
                if header is not None:
                    return header
    return _find_go12_pclntab(data)


_GO12_VERSION = "go1.2-1.15"


def _find_go12_pclntab(data: bytes) -> GoPclntabHeader | None:
    """Find a go1.2-go1.15 `pclntab`, which has no name-table offset.

    `pcHeader` is magic, pad, pad, minLC, ptrSize, `nfunctab`; `functab` follows as
    (entry, funcoff) pairs with absolute addresses, and `nameoff` is relative to
    the table start. Accepted only if the whole table walks cleanly.
    """
    for little_endian in (True, False):
        endian = "<" if little_endian else ">"
        needle = struct.pack(endian + "I", _GO12_MAGIC)
        search_from = 0
        while (offset := data.find(needle, search_from)) >= 0:
            search_from = offset + 1
            if offset + 8 > len(data):
                break
            pad1, pad2, min_lc, ptr_size = data[offset + 4 : offset + 8]
            if pad1 or pad2 or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
                continue
            word = "Q" if ptr_size == 8 else "I"
            try:
                nfunc = struct.unpack_from(endian + word, data, offset + 8)[0]
            except struct.error:
                continue
            header = GoPclntabHeader(
                offset=offset,
                go_version=_GO12_VERSION,
                ptr_size=ptr_size,
                little_endian=little_endian,
                nfunc=nfunc,
                funcname_start=offset,  # nameoff is relative to the table start
                funcname_end=len(data),
                pcln_offset=8 + ptr_size,
                text_start=None,
            )
            index = build_function_index(data, header)
            if index is not None and _names_look_real(index.functions):
                return header
    return None


def _names_look_real(functions: tuple[GoFunction, ...]) -> bool:
    """True if names look like names: no control characters, mostly printable ASCII.

    go1.15 uses `·` in local type names (`net.dialResult·1`)."""
    if any(ch < " " for f in functions for ch in f.name):
        return False
    ascii_names = sum(1 for f in functions if "�" not in f.name)
    return ascii_names >= 0.99 * len(functions)


def _decode_header(
    data: bytes,
    offset: int,
    endian: str,
    little_endian: bool,
    version: str,
    has_reserved_slot: bool,
) -> GoPclntabHeader | None:
    if offset + 8 > len(data):
        return None
    pad1, pad2, min_lc, ptr_size = data[offset + 4 : offset + 8]
    if pad1 != 0 or pad2 != 0 or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
        return None

    word = "Q" if ptr_size == 8 else "I"
    cursor = offset + 8
    try:
        nfunc = struct.unpack_from(endian + word, data, cursor)[0]
        cursor += ptr_size  # nfunc
        cursor += ptr_size  # nfiles
        text_start: int | None = None
        if has_reserved_slot:
            # The slot that used to hold `textStart`. Go's own source says it
            # is "no longer stored as it requires a relocation" — but measured
            # across real 1.18, 1.19, 1.21 and 1.23 builds it still holds a
            # real base (0x401000 in every one). So: read it, treat 0 as
            # absent, and never *require* it. `build_function_index` degrades
            # to relative addresses when it is missing rather than inventing
            # one. It must not be mistaken for `funcnameOffset`; doing so is
            # the misparse this module's docstring describes.
            raw_text_start = struct.unpack_from(endian + word, data, cursor)[0]
            text_start = raw_text_start or None
            cursor += ptr_size
        funcname_offset, cu_offset = struct.unpack_from(endian + "2" + word, data, cursor)
        # filetabOffset, pctabOffset, then pclnOffset — functab's location.
        pcln_offset = struct.unpack_from(endian + "5" + word, data, cursor)[4]
    except struct.error:
        return None

    if funcname_offset > _MAX_SANE_HEADER_OFFSET or cu_offset <= funcname_offset:
        return None

    start, end = offset + funcname_offset, offset + cu_offset
    if not _plausible_name_table(data, start, end):
        return None

    return GoPclntabHeader(
        offset=offset,
        go_version=version,
        ptr_size=ptr_size,
        little_endian=little_endian,
        nfunc=nfunc,
        funcname_start=start,
        funcname_end=end,
        pcln_offset=pcln_offset,
        text_start=text_start,
    )


# `functab` entry shape, and where `nameOff` sits inside the `_func` record it
# points at. Both changed at go1.18, and both were verified against real
# binaries from every supported release (see
# `tests/_internal/native/test_go_pclntab_corpus.py`) rather than taken from
# the runtime source alone:
#
#   go1.16/1.17  functab = {entry uintptr, funcoff uintptr}  -- absolute address
#                _func   = {entry uintptr, nameoff int32, ...}
#   go1.18+      functab = {entryoff uint32, funcoff uint32} -- relative to textStart
#                _func   = {entryOff uint32, nameOff  int32, ...}
_MODERN_FUNCTAB = ("go1.18-1.19", "go1.20+")

# A binary with more functions than this is not a binary we are reading
# correctly. Real upper end measured: kubectl.exe at 80,224.
_MAX_PLAUSIBLE_NFUNC = 4_000_000


def text_start_of(data: bytes, header: GoPclntabHeader) -> int | None:
    """Base address for go1.18+ `functab` offsets, or `None`.

    Taken from the container like Go's tools (ELF `.text` address; PE ImageBase
    + `.text` RVA). The header slot is the fallback; go1.26+ no longer fills it.
    """
    for section in sections_of(data):
        if section.name == ".text" and section.virtual_address is not None:
            return section.virtual_address
    return header.text_start


def build_function_index(data: bytes, header: GoPclntabHeader) -> GoFunctionIndex | None:
    """Every function's address and name from `functab`, or `None` if absent or implausible.

    Needed to name a code address, not to list algorithms. On go1.18+ entries
    are offsets from `text_start_of`; if no base is known they stay relative
    (`addresses_are_absolute=False`).
    """
    if header.nfunc <= 0 or header.nfunc > _MAX_PLAUSIBLE_NFUNC:
        return None

    endian = "<" if header.little_endian else ">"
    modern = header.go_version in _MODERN_FUNCTAB
    word = "Q" if header.ptr_size == 8 else "I"

    entry_format = endian + ("2I" if modern else "2" + word)
    entry_size = 8 if modern else 2 * header.ptr_size
    name_offset_within_func = 4 if modern else header.ptr_size

    base = header.offset + header.pcln_offset
    # `funcoff` is relative to `functab` since go1.16, but to the table start
    # (the header) before it.
    func_base = header.offset if header.go_version == _GO12_VERSION else base
    # `functab` holds nfunc+1 entries; the trailing one is a sentinel marking
    # the end of the text segment, which is what bounds the last function.
    if base + (header.nfunc + 1) * entry_size > len(data):
        return None

    text_start = text_start_of(data, header) if modern else None
    text_base = text_start if modern else 0
    absolute = not modern or text_start is not None

    functions: list[GoFunction] = []
    try:
        for index in range(header.nfunc):
            entry_off, func_off = struct.unpack_from(entry_format, data, base + index * entry_size)
            name_off = struct.unpack_from(
                endian + "i", data, func_base + func_off + name_offset_within_func
            )[0]
            name = _read_name(data, header, name_off)
            if name is None:
                return None
            functions.append(GoFunction(address=(text_base or 0) + entry_off, name=name))
        sentinel = struct.unpack_from(entry_format, data, base + header.nfunc * entry_size)[0]
    except struct.error:
        return None

    if not functions:
        return None
    # Ascending order is a format guarantee the runtime's own PC lookup relies
    # on. Asserting it here rather than sorting: if it does not hold, we have
    # misread the table, and quietly sorting would hide that.
    if any(b.address < a.address for a, b in itertools.pairwise(functions)):
        return None

    return GoFunctionIndex(
        functions=tuple(functions),
        addresses_are_absolute=absolute,
        text_end=(text_base or 0) + sentinel,
        addresses=tuple(function.address for function in functions),
    )


def _read_name(data: bytes, header: GoPclntabHeader, name_off: int) -> str | None:
    """One NUL-terminated name from `funcnametab`.

    An out-of-region offset fails the whole index rather than giving a wrong name.
    """
    start = header.funcname_start + name_off
    if not (header.funcname_start <= start < header.funcname_end):
        return None
    end = data.find(b"\x00", start, header.funcname_end)
    if end < 0:
        return None
    return data[start:end].decode("utf-8", "replace")


def iter_function_names(data: bytes, header: GoPclntabHeader) -> list[str]:
    """Every name in `funcnametab`, in order (Go 1.16+, a flat string table).

    Bounded by `cu_offset`. Includes inlined functions, so it lists more than
    GoReSym, which walks `functab` (dossier 0017). Names are UTF-8 (`·` in
    closures: `(*Conn).Close·dwrap·1`).
    """
    if header.go_version == _GO12_VERSION:
        # Before 1.16 names are interleaved with other tables: walk `functab`.
        index = build_function_index(data, header)
        return [] if index is None else [f.name for f in index.functions]
    blob = data[header.funcname_start : header.funcname_end]
    return [name.decode("utf-8", "replace") for name in blob.split(b"\x00") if name]


def _package_of(name: str) -> str | None:
    """The mapped package for a function name, or `None`.

    Matches a package prefix followed by `.` (`crypto/ed25519.Sign`, not
    `crypto/ed25519internal.Foo`). The longest prefix wins.
    """
    candidate = _unversioned(import_path_form(name))
    best: str | None = None
    for package in _PACKAGES:
        if candidate.startswith(package + ".") and (best is None or len(package) > len(best)):
            best = package
    return best


_MAJOR_VERSION = re.compile(r"/v[0-9]+(?=[/.]|$)")


def _unversioned(name: str) -> str:
    """`github.com/btcsuite/btcd/btcec/v2/ecdsa.Sign` -> `.../btcec/ecdsa.Sign`.

    Only for module paths (a dot in the first element): the standard library has
    no major versions, and `crypto/internal/entropy/v1.0.0` is a real package."""
    head = name.split("/", 1)[0]
    return _MAJOR_VERSION.sub("", name) if "." in head else name


# Words that make an unmapped package worth reporting: a package path built from
# them is crypto, even if no rule says which algorithm. Whole path elements, split
# on `/ . - _`; a trailing number is ignored (`kyber768`, `aes256`), so short words
# that are only crypto with a number (`sm2`, `p256`) are listed with one.
_CRYPTO_WORDS = frozenset(
    {
        "crypto", "cryptography", "cipher", "ciphers", "aead", "aes", "des", "3des", "rsa",
        "dsa", "ecdsa", "ecdh", "eddsa", "ed25519", "ed448", "x25519", "x448", "curve25519",
        "secp256k1", "secp256r1", "p256", "p384", "p521", "sm2", "sm3", "sm4", "sm9", "zuc",
        "gmsm", "kyber", "mlkem", "kem", "mldsa", "dilithium", "falcon", "sphincs", "slhdsa",
        "frodo", "ntru", "pqc", "oqs", "liboqs", "hpke", "hkdf", "pbkdf2", "scrypt", "argon2",
        "bcrypt", "blake", "blake2b", "blake2s", "blake3", "sha", "sha1", "sha2", "sha3", "md4",
        "md5", "keccak", "ripemd", "ripemd160", "chacha", "chacha20", "poly1305", "salsa",
        "salsa20", "xsalsa20", "hmac", "cmac", "gcm", "openpgp", "pgp", "gpg", "gnupg", "pkcs",
        "pkcs1", "pkcs7", "pkcs8", "pkcs11", "pkcs12", "x509", "tls", "dtls", "ssh", "jose",
        "jwt", "jwk", "jws", "jwe", "nacl", "sodium", "libsodium", "bls", "bls12381", "bn256",
        "bn254", "ecies", "elgamal", "schnorr", "musig2", "frost", "signify", "minisign",
        "tink", "openssl", "boringssl", "wolfssl", "mbedtls", "keystore",
    }
)  # fmt: skip
_PATH_WORD = re.compile(r"[/._-]+")
_KNOWN_PREFIXES = tuple(p + "/" for p in itertools.chain(_PACKAGES, _NAMES_NO_ALGORITHM))
# Hosts whose repositories sit one element deeper: `github.com/<owner>/<repo>`.
_OWNER_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org", "golang.org"})


def _repo_depth(parts: list[str]) -> int:
    """Elements in a module path's repository root: 3 under `github.com`, else 2."""
    return 3 if parts[0] in _OWNER_HOSTS else 2


_THIRD_PARTY = [
    p.split("/")
    for p in itertools.chain(_PACKAGES, _NAMES_NO_ALGORITHM)
    if "." in p.split("/", 1)[0]
]
# Every ancestor below the repository root (`github.com/cloudflare/circl/kem`) of a
# known third-party package, and the roots themselves: the inside of a known library.
_MAPPED_ANCESTORS = frozenset(
    "/".join(parts[:n]) for parts in _THIRD_PARTY for n in range(_repo_depth(parts) + 1, len(parts))
)
_KNOWN_ROOTS = frozenset("/".join(parts[: _repo_depth(parts)]) for parts in _THIRD_PARTY)
_TRAILING_NUMBER = re.compile(r"[0-9]+$")


def _package_path(name: str) -> str:
    """`github.com/a/b.(*T).M` -> `github.com/a/b`; generic arguments dropped first.

    The path ends at the first `.` after the first element (which may be a domain),
    not after the last `/`: a promoted method can carry another package's path,
    as in `github.com/cloudflare/circl/hpke.shortKEM.crypto/ecdh.Curve`."""
    plain = name.split("[", 1)[0]
    parts = plain.split("/")
    if len(parts) == 1 or "." not in parts[0] or parts[0].startswith("main."):
        return plain.split(".", 1)[0]  # fmt.Println, main.main, net/http.Get
    for i, part in enumerate(parts[1:], start=1):
        if "." in part:
            version = re.match(r"[^.]*\.v[0-9]+(?=\.|$)", part)  # gopkg.in/yaml.v3
            return "/".join([*parts[:i], version.group(0) if version else part.split(".", 1)[0]])
    return plain


def _looks_crypto(package: str) -> bool:
    """Whether a path element reads as crypto. A module's host and owner do not count:
    `github.com/x448/float16` is a float library whose owner is called x448."""
    parts = package.split("/")
    if "." in parts[0]:
        parts = parts[_repo_depth(parts) - 1 :]
    for word in _PATH_WORD.split("/".join(parts).lower()):
        if word in _CRYPTO_WORDS or _TRAILING_NUMBER.sub("", word) in _CRYPTO_WORDS:
            return True
    return False


def unrecognized_crypto_packages(names: GoNames, main_module: str | None = None) -> tuple[str, ...]:
    """Packages that look like crypto but that no table maps, nor names as naming nothing.

    The safety net under `_PACKAGES`: a library we have no rule for is reported as
    present rather than silently missing. `main` and the non-crypto standard
    library never qualify; nor does a sub-package of a mapped package (a library's
    own `internal/...`) or a package that shares a mapped package's parent inside a
    third-party library (circl's `kem` or `pke/kyber/internal/common`): the
    library's mapped packages already report it. The program's own module
    (`main_module`, from its build info) is left out too: its crypto is the
    libraries it calls, which are reported themselves."""
    found: set[str] = set()
    own = None if main_module is None else _unversioned(main_module) + "/"
    candidates = itertools.chain(
        (
            _package_path(_unversioned(import_path_form(f)))
            for f in names.functions
            # compiler-made: `type:.eq.crypto/x.T`, `go:struct { ... }`
            if not f.startswith(("type:", "type.", "go:"))
        ),
        (_unversioned(import_path_form(p)) for p in names.packages),
    )
    for package in set(candidates):
        head = package.split("/", 1)[0]
        if "." not in head and head != "crypto":
            continue  # main, runtime, net/http ...: the standard library outside crypto/
        if package in _PACKAGES or package in _NAMES_NO_ALGORITHM:
            continue
        if own is not None and (package + "/").startswith(own):
            continue
        if any(package.startswith(k) for k in _KNOWN_PREFIXES) or _within_known_library(package):
            continue
        if _looks_crypto(package):
            found.add(package)
    return tuple(sorted(found))


def _within_known_library(package: str) -> bool:
    """Whether a third-party package is inside a known library: beside a known
    package below the repository root, or one of the library's `internal` packages."""
    parts = package.split("/")
    if "." not in parts[0]:
        return False
    depth = _repo_depth(parts)
    if any("/".join(parts[:n]) in _MAPPED_ANCESTORS for n in range(depth + 1, len(parts) + 1)):
        return True
    return "internal" in parts[depth:] and "/".join(parts[:depth]) in _KNOWN_ROOTS


def _function_of(name: str) -> str | None:
    """The `_FUNCTIONS` key a name is or sits under (`crypto/tls.prf12.func1`), or `None`."""
    candidate = _POINTER_RECEIVER.sub(r"\1", import_path_form(name))
    for key in _FUNCTIONS:
        if candidate == key or candidate.startswith(key + "."):
            return key
    return None


def read_go_names(data: bytes) -> GoNames | None:
    """Go names from gc's `pclntab` or gccgo's symbols and export data.

    `None` for non-Go input or unreadable tables; use `is_go_binary` to tell them apart."""
    header = find_pclntab(data)
    if header is not None:
        return GoNames(
            functions=tuple(iter_function_names(data, header)),
            function_source=GoNameSource.PCLNTAB,
            pclntab=header,
        )
    if not is_gccgo_binary(data):
        return None
    gccgo = read_gccgo_names(data)
    if not gccgo.functions and not gccgo.packages:
        return None
    return GoNames(
        functions=gccgo.functions,
        function_source=GoNameSource.GCCGO_SYMBOLS,
        packages=gccgo.packages,
    )


def scan_go_symbols(data: bytes, names: GoNames | None = None) -> tuple[GoSymbolHit, ...]:
    """Crypto packages and `_FUNCTIONS` entries among a binary's Go names. One hit per package.

    Empty for non-Go input and for Go binaries with unreadable names; use
    `is_go_binary` to tell them apart.
    """
    if names is None:
        names = read_go_names(data)
    if names is None:
        return ()

    first_seen: dict[str, str] = {}
    counts: dict[str, int] = {}
    for name in names.functions:
        for key in (_package_of(name), _function_of(name)):
            if key is None:
                continue
            counts[key] = counts.get(key, 0) + 1
            first_seen.setdefault(key, name)
    # A package list names whole packages; it adds only those no function named.
    exported_only = sorted(
        {p for p in map(_mapped_package, names.packages) if p is not None} - counts.keys()
    )

    # Names alone answer "which algorithms are here"; the index is what puts an
    # address on them. It is optional on purpose — a binary whose `functab` we
    # cannot read should still report its packages, just without addresses.
    addresses: dict[str, int] = {}
    index = None if names.pclntab is None else build_function_index(data, names.pclntab)
    if index is not None and index.addresses_are_absolute:
        wanted = set(first_seen.values())
        for function in index.functions:
            if function.name in wanted:
                addresses.setdefault(function.name, function.address)

    offset = None if names.pclntab is None else names.pclntab.offset
    hits = []
    for key in sorted(counts):
        # A key is a package path, or (for _FUNCTIONS) a function under one.
        # A function key stays whole in `package` (`crypto/tls.prf12`), so it
        # never collides with the package-level hit for the same package.
        meta = _PACKAGES.get(key) or _FUNCTIONS[key]
        function_name = first_seen[key]
        hits.append(
            GoSymbolHit(
                package=key,
                registry_ref=meta.registry_ref,
                kind=meta.kind,
                operation=meta.operation,
                function=function_name,
                function_count=counts[key],
                source=names.function_source,
                offset=offset,
                mode=meta.mode,
                address=addresses.get(function_name),
            )
        )
    for package in exported_only:
        meta = _PACKAGES[package]
        hits.append(
            GoSymbolHit(
                package=package,
                registry_ref=meta.registry_ref,
                kind=meta.kind,
                operation=meta.operation,
                function=None,
                function_count=0,
                source=GoNameSource.GCCGO_PACKAGES,
                offset=None,
                mode=meta.mode,
            )
        )
    return tuple(hits)


def _mapped_package(path: str) -> str | None:
    """The `_PACKAGES` key an import path is, after vendoring is undone."""
    candidate = import_path_form(path)
    return candidate if candidate in _PACKAGES else None


# Go 1.2 pclntab header, either byte order: magic, two zero bytes, instruction quantum 1/2/4,
# pointer size 4/8 (`runtime/symtab.go`).
_GO12_HEADER = re.compile(
    rb"\xfb\xff\xff\xff\x00\x00[\x01\x02\x04][\x04\x08]"
    rb"|\xff\xff\xff\xfb\x00\x00[\x01\x02\x04][\x04\x08]"
)


def is_go_binary(data: bytes) -> bool:
    """True if Go build metadata is present, even if names could not be read."""
    if find_pclntab(data) is not None or is_gccgo_binary(data):
        return True
    # The Go 1.2 table's header, not its 4-byte magic alone: `fb ff ff ff` is -5 as an int32,
    # in the code of nearly every large native binary (libcrypto, libpython, zlib in a Python
    # bundle were all "Go with stripped metadata").
    if _GO12_HEADER.search(data):
        return True
    return b"\xff Go buildinf:" in data or b"go.buildid" in data or b"go:buildid" in data
