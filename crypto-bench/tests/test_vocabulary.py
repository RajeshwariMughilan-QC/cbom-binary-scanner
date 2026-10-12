"""Canonical vocabulary (spec section 6): aliases, hierarchy, and coverage of every spec section 4 name."""
import pytest

from scorer.vocabulary import Vocabulary


@pytest.mark.parametrize("name,family,algorithm,params", [
    ("aes-256-gcm", "AES", "AES-256", {"key_bits": 256, "mode": "GCM"}),
    ("AES/CBC/PKCS5Padding", "AES", "AES", {"mode": "CBC", "padding": "PKCS7"}),
    ("aes256cbc", "AES", "AES-256", {"key_bits": 256, "mode": "CBC"}),
    ("Rijndael", "AES", "AES", {}),
    ("CALG_AES_256", "AES", "AES-256", {"key_bits": 256}),
    ("BCRYPT_AES_ALGORITHM", "AES", "AES", {}),
    ("DESede/CBC/PKCS5Padding", "3DES", "3DES", {"mode": "CBC", "padding": "PKCS7"}),
    ("TDEA", "3DES", "3DES", {}),
    ("HmacSHA256", "HMAC", "HMAC", {"hash": "SHA-256"}),
    ("PBKDF2WithHmacSHA256", "PBKDF2", "PBKDF2", {"hash": "SHA-256"}),
    ("RSA-2048-OAEP", "RSA", "RSA", {"key_bits": 2048, "padding": "OAEP"}),
    ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", "RSA", {"padding": "OAEP"}),
    ("ECDSA-P256", "ECDSA", "ECDSA", {"curve": "secp256r1"}),
    ("prime256v1", "EC-curve", "secp256r1", {}),
    ("P-384", "EC-curve", "secp384r1", {}),
    ("ssh-ed25519", "EdDSA", "Ed25519", {}),
    ("Kyber768", "ML-KEM", "Kyber-768", {}),
    ("ML-KEM-768", "ML-KEM", "ML-KEM-768", {}),
    ("TLSv1.2", "Protocol", "TLS-1.2", {}),
    ("chacha20-poly1305", "ChaCha", "ChaCha20-Poly1305", {}),
    ("sha256WithRSAEncryption", "SHA-2", "SHA-256", {}),
])
def test_resolution(vocab, name, family, algorithm, params):
    c = vocab.resolve(name)
    assert c, f"{name} did not resolve"
    assert (c[0].family, c[0].algorithm) == (family, algorithm)
    for k, v in params.items():
        assert c[0].pdict.get(k) == v


def test_signature_pair_resolves_to_hash_and_public_key(vocab):
    c = vocab.resolve("SHA256withRSA")
    assert [x.algorithm for x in c] == ["SHA-256", "RSA"] and c[1].pdict["padding"] == "PKCS1"


def test_unknown_name_is_unresolved(vocab):
    assert vocab.resolve("FooCipher-9000") == []


def test_aliases_are_unique_across_records(vocab):
    seen = {}
    for r in vocab.records.values():
        for n in [r["id"]] + r.get("aliases", []):
            k = n.lower()
            assert seen.get(k, r["id"]) == r["id"], f"alias {n!r} claimed by {seen[k]} and {r['id']}"
            seen[k] = r["id"]


def test_every_record_is_self_resolving_with_consistent_family(vocab):
    for rid, r in vocab.records.items():
        c = vocab.resolve(rid)
        assert c and c[0].family == r["family"], rid


def test_family_algorithm_params_hierarchy(vocab):
    c = vocab.resolve("AES-128-GCM")[0]
    assert c.family == "AES" and c.algorithm == "AES-128" and c.pdict == {"key_bits": 128, "mode": "GCM"}


def test_vocabulary_covers_spec_section4(vocab):
    names = """AES-128 AES-192 AES-256 DES 3DES Blowfish Twofish Serpent Camellia ARIA SEED SM4 CAST5 IDEA RC2 GOST28147-89 Kuznyechik
    AES-128-ECB AES-128-CBC AES-128-CFB AES-128-OFB AES-128-CTR AES-128-GCM AES-128-CCM AES-128-XTS AES-128-OCB AES-128-SIV AES-128-KW
    RC4 ChaCha20 Salsa20 XChaCha20 ChaCha20-Poly1305 AES-128-GCM-SIV
    MD4 MD5 SHA-1 SHA-224 SHA-256 SHA-384 SHA-512 SHA-512/256 SHA3-224 SHA3-256 SHA3-384 SHA3-512 SHAKE128 SHAKE256 BLAKE2b BLAKE2s BLAKE3 RIPEMD-160 Whirlpool SM3 Streebog-256
    HMAC HMAC-SHA-256 CMAC GMAC Poly1305 SipHash PBKDF2 HKDF scrypt Argon2i Argon2d Argon2id bcrypt KBKDF
    RSA RSA-1024 RSA-2048 RSA-3072 RSA-4096 DSA DSA-1024 DSA-2048 DH DH-modp2048 DH-ffdhe2048 ECDH ECDSA
    secp256r1 secp384r1 secp521r1 secp256k1 brainpoolP256r1 brainpoolP384r1 brainpoolP512r1 Curve25519 X25519 Curve448 X448 Ed25519 Ed448 SM2
    ML-KEM-512 ML-KEM-768 ML-KEM-1024 ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA SLH-DSA-SHA2-128s Falcon X25519MLKEM768
    CTR-DRBG HMAC-DRBG Hash-DRBG getrandom BCryptGenRandom SecureRandom TLS-1.0 TLS-1.1 TLS-1.2 TLS-1.3 SSLv3 SSH-2 DTLS""".split()
    missing = [n for n in names if not vocab.resolve(n)]
    assert not missing, missing


def test_dash_joined_signature_scheme_names_resolve_to_hash_and_key_algorithm():
    v = Vocabulary()
    assert [(c.id, dict(c.params)) for c in v.resolve("SHA256-RSA")] == [("SHA-256", {}), ("RSA", {"padding": "PKCS1"})]
    assert [c.id for c in v.resolve("ECDSA-SHA384")] == ["SHA-384", "ECDSA"]
    assert [(c.id, dict(c.params)) for c in v.resolve("SHA256-RSAPSS")][1] == ("RSA", {"padding": "PSS"})


def test_rfc_group_names_resolve_to_their_groups():
    v = Vocabulary()
    assert v.resolve("ffdhe2048")[0].id == "DH-ffdhe2048"
    assert v.resolve("modp-group-14")[0].id == "DH-modp2048"     # RFC 3526 group 14 = 2048-bit MODP
