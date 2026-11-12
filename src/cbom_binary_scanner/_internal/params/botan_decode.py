"""Botan algorithm names for the C++ parameter rules (dossier 0031).

Botan names everything with one grammar (its handbook, "Algorithm names"): a cipher with a key
size (`AES-256`), a mode after a slash (`AES-256/GCM`, `AES-128/CBC/PKCS7`), a construction with
its parameter in brackets (`HMAC(SHA-256)`, `PBKDF2(SHA-256)`, `SHA-3(256)`), and padding schemes
for public-key operations (`PSS(SHA-256)`, `EMSA4(SHA-256)`, `OAEP(SHA-256)`). `parse` turns a name
into the scanner's fields; a name outside the grammar gives no field (unread, never guessed).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from cbom_binary_scanner._internal.params.rules import RuleSet

Value = dict[str, object]
Decoded = str | int
Decoder = Callable[[Sequence[Value], RuleSet], list[Decoded]]

_HASHES = {
    "SHA-1": "SHA-1",
    "SHA-160": "SHA-1",
    "SHA-224": "SHA-224",
    "SHA-256": "SHA-256",
    "SHA-384": "SHA-384",
    "SHA-512": "SHA-512",
    "SHA-512-256": "SHA-512/256",
    "SHA-3(224)": "SHA3-224",
    "SHA-3(256)": "SHA3-256",
    "SHA-3(384)": "SHA3-384",
    "SHA-3(512)": "SHA3-512",
    "MD5": "MD5",
    "RIPEMD-160": "RIPEMD-160",
    "SM3": "SM3",
    "BLAKE2b(256)": "BLAKE2b-256",
    "BLAKE2b(512)": "BLAKE2b-512",
    "BLAKE2b": "BLAKE2b-512",
    "BLAKE2s(256)": "BLAKE2s-256",
    "Whirlpool": "WHIRLPOOL",
}
_CIPHERS = {
    "AES": "AES",
    "Camellia": "Camellia",
    "ARIA": "ARIA",
    "SEED": "SEED",
    "SM4": "SM4",
    "Serpent": "Serpent",
    "Twofish": "Twofish",
    "Blowfish": "Blowfish",
    "DES": "DES",
    "TripleDES": "3DES",
    "3DES": "3DES",
    "IDEA": "IDEA",
    "CAST-128": "CAST5",
    "CAST5": "CAST5",
}
_MODES = {
    "GCM": "GCM",
    "CBC": "CBC",
    "CTR": "CTR",
    "CFB": "CFB",
    "OFB": "OFB",
    "ECB": "ECB",
    "CCM": "CCM",
    "OCB": "OCB",
    "EAX": "EAX",
    "SIV": "SIV",
    "XTS": "XTS",
    "CTS": "CTS",
}
_PADDINGS = {
    "PKCS7": "PKCS7",
    "OneAndZeros": "ISO7816-4",
    "X9.23": "ANSI-X9.23",
    "ESP": "ESP",
    "NoPadding": "none",
    "CTS": "CTS",
}
_PK_PADDING = {
    "PSS": "PSS",
    "PSSR": "PSS",
    "EMSA4": "PSS",
    "EMSA-PSS": "PSS",
    "PSS_Raw": "PSS",
    "PKCS1v15": "PKCS1v15",
    "EMSA3": "PKCS1v15",
    "EMSA_PKCS1": "PKCS1v15",
    "EMSA-PKCS1-v1_5": "PKCS1v15",
    "OAEP": "OAEP",
    "EME-OAEP": "OAEP",
    "EME1": "OAEP",
    "EME-PKCS1-v1_5": "PKCS1v15",
    "EME-PKCS1": "PKCS1v15",
}
_CURVES = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp224r1": "P-224",
    "secp192r1": "P-192",
    "secp256k1": "secp256k1",
    "brainpool256r1": "brainpoolP256r1",
    "brainpool384r1": "brainpoolP384r1",
    "brainpool512r1": "brainpoolP512r1",
    "x25519": "X25519",
    "curve25519": "X25519",
    "sm2p256v1": "SM2",
}
# Public-key algorithm names `create_private_key` takes (Botan's pk_algs.cpp spelling).
_PK_ALGORITHMS = {
    "RSA": "RSA",
    "ECDSA": "ECDSA",
    "ECDH": "ECDH",
    "DH": "DH",
    "DSA": "DSA",
    "Ed25519": "Ed25519",
    "Ed448": "Ed448",
    "X25519": "X25519",
    "Curve25519": "X25519",
    "X448": "X448",
    "ElGamal": "ElGamal",
    "SM2": "SM2",
    "ECGDSA": "ECGDSA",
    "ECKCDSA": "ECKCDSA",
    "ML-KEM": "ML-KEM",
    "ML-DSA": "ML-DSA",
    "SLH-DSA": "SLH-DSA",
    "Kyber": "Kyber",
    "Dilithium": "Dilithium",
    "SPHINCS+": "SPHINCS+",
    "XMSS": "XMSS",
    "FrodoKEM": "FrodoKEM",
    "HSS-LMS": "LMS",
    "ClassicMcEliece": "Classic-McEliece",
}
_CIPHER_KEY = re.compile(r"^(?P<c>[A-Za-z0-9-]+?)-(?P<bits>128|192|256)$")


def _cipher(token: str) -> dict[str, str]:
    """`AES-256` -> AES, 256 bits; `TripleDES` -> 3DES."""
    if token in _CIPHERS:
        return {"algorithm": _CIPHERS[token]}
    m = _CIPHER_KEY.match(token)
    if m and m.group("c") in _CIPHERS:
        return {"algorithm": _CIPHERS[m.group("c")], "key_size": m.group("bits")}
    return {}


def _inner(name: str, head: str) -> str | None:
    m = re.fullmatch(rf"{re.escape(head)}\((.*)\)", name)
    return m.group(1) if m else None


def parse(name: str) -> dict[str, str]:
    """A Botan algorithm name -> {algorithm, mode, padding, key_size, hash_algorithm, curve}."""
    name = name.strip()
    if name in _PK_ALGORITHMS:
        return {"algorithm": _PK_ALGORITHMS[name]}
    if name in _HASHES:
        return {"algorithm": _HASHES[name]}
    if name in ("ChaCha20Poly1305", "ChaCha20-Poly1305"):
        return {"algorithm": "ChaCha20-Poly1305"}
    if name in ("ChaCha(20)", "ChaCha20"):
        return {"algorithm": "ChaCha20"}
    if name in ("Argon2d", "Argon2i", "Argon2id", "Scrypt", "Bcrypt-PBKDF", "Poly1305"):
        return {"algorithm": {"Scrypt": "scrypt", "Bcrypt-PBKDF": "bcrypt-pbkdf"}.get(name, name)}
    if name.lower() in _CURVES:
        return {"curve": _CURVES[name.lower()]}
    if "/" in name:  # a cipher mode: AES-256/GCM, AES-128/CBC/PKCS7, AES-256/GCM(16)
        parts = name.split("/")
        out = _cipher(parts[0])
        mode = re.sub(r"\(.*\)$", "", parts[1])
        if not out or mode not in _MODES:
            return {}
        out["mode"] = _MODES[mode]
        if len(parts) > 2 and parts[2] in _PADDINGS:
            out["padding"] = _PADDINGS[parts[2]]
        return out
    for head, algorithm in (
        ("HMAC", "HMAC"),
        ("HKDF", "HKDF"),
        ("KDF2", "KDF2"),
        ("PBKDF2", "PBKDF2"),
        ("TLS-12-PRF", "TLS1-PRF"),
    ):
        inner = _inner(name, head)
        if inner is not None:
            inner = _inner(inner, "HMAC") or inner  # PBKDF2(HMAC(SHA-256))
            return (
                {"algorithm": algorithm, "hash_algorithm": _HASHES[inner]}
                if inner in _HASHES
                else {}
            )
    for head in ("CMAC", "GMAC", "CTR", "CTR-BE"):
        inner = _inner(name, head)
        if inner is not None:
            cipher = _cipher(inner)
            if not cipher:
                return {}
            if head in ("CTR", "CTR-BE"):
                return cipher | {"mode": "CTR"}
            return {"algorithm": head}
    for head, padding in _PK_PADDING.items():  # PSS(SHA-256), OAEP(SHA-256), PKCS1v15(SHA-256)
        inner = _inner(name, head)
        if inner is not None:
            hash_name = inner.split(",")[0].strip()
            return {"padding": padding} | (
                {"hash_algorithm": _HASHES[hash_name]} if hash_name in _HASHES else {}
            )
        if name == head:
            return {"padding": padding}
    if (inner := _inner(name, "EMSA1")) is not None and inner in _HASHES:  # ECDSA / DSA hashing
        return {"hash_algorithm": _HASHES[inner]}
    return _cipher(name)


def _field(field: str) -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        out: list[Decoded] = []
        for v in values:
            text = v.get("str")
            if isinstance(text, str):
                value = parse(text).get(field)
                if value is not None:
                    out.append(int(value) if field == "key_size" else value)
        return out

    return decode


def _key_params(field: str) -> Decoder:
    """`create_private_key("RSA", rng, "3072")` / `("ECDSA", rng, "secp384r1")`: digits are a key
    size in bits, a curve name is a curve."""

    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        out: list[Decoded] = []
        for v in values:
            text = v.get("str")
            if not isinstance(text, str):
                continue
            if field == "key_size" and text.isdigit():
                out.append(int(text))
            elif field == "curve" and text.lower() in _CURVES:
                out.append(_CURVES[text.lower()])
        return out

    return decode


BOTAN_DECODERS: dict[str, Decoder] = {
    "botan_algorithm": _field("algorithm"),
    "botan_mode": _field("mode"),
    "botan_padding": _field("padding"),
    "botan_key_size": _field("key_size"),
    "botan_hash": _field("hash_algorithm"),
    "botan_curve": _field("curve"),
    "botan_key_bits": _key_params("key_size"),
    "botan_key_curve": _key_params("curve"),
}
