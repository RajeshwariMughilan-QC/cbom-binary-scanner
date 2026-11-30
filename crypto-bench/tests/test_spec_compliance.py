"""Spec rules that must hold for the generated suite: sections 2.5, 2.7, 4, 5.12, 13."""
import json
from collections import defaultdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GT = ROOT / "ground_truth"


@pytest.fixture(scope="module")
def recs():
    fs = sorted(list((GT / "public").glob("*.json")) + list((GT / "holdout").glob("*.json")))
    if not fs:
        pytest.skip("no ground truth generated: run `make build`")
    return [json.loads(f.read_text(encoding="utf-8")) for f in fs]


def test_negatives_are_at_least_15_percent(recs):
    neg = sum(r["negative"] for r in recs)
    assert neg / len(recs) >= 0.15, f"{neg}/{len(recs)} = {neg / len(recs):.1%}"


def test_holdout_is_20_percent(recs):
    h = sum(r["split"] == "holdout" for r in recs)
    assert abs(h / len(recs) - 0.20) <= 0.02, f"{h}/{len(recs)} = {h / len(recs):.1%}"


def test_holdout_is_stratified_across_types(recs):
    types = defaultdict(lambda: [0, 0])
    for r in recs:
        types[r["type"]][r["split"] == "holdout"] += 1
    for t, (pub, hold) in types.items():
        if pub + hold >= 5:
            assert hold >= 1, f"type {t} has no holdout inputs"


def test_holdout_groups_never_straddle_the_split(recs):
    seen = defaultdict(set)
    for r in recs:
        seen[r["group"]].add(r["split"])
    straddling = [g for g, s in seen.items() if len(s) > 1]
    assert not straddling, straddling[:5]


def test_decoys_have_must_not_report(recs):
    bad = [r["input_id"] for r in recs if r["negative"] and r["findings"] == [] and not r["must_not_report"] and "decoy" in r.get("tags", [])]
    assert not bad
    decoys = [r for r in recs if "decoy" in r.get("tags", [])]
    assert all(r["must_not_report"] for r in decoys), "a decoy input must name what must not be reported"


def test_negative_inputs_have_no_expected_crypto_findings(recs):
    bad = [r["input_id"] for r in recs if r["negative"] and any(f["usage"] in ("called", "present", "linked_only") for f in r["findings"])]
    assert not bad, bad[:5]


def test_linked_only_variants_exist(recs):
    assert any(f["usage"] == "linked_only" for r in recs for f in r["findings"])


SPEC4 = {   # label -> predicate over a resolved canon (family, algorithm, params)
    **{n: (lambda c, n=n: c.algorithm == n or c.family == n) for n in
       ["AES-128", "AES-192", "AES-256", "DES", "3DES", "Blowfish", "Twofish", "Serpent", "Camellia", "ARIA", "SEED", "SM4", "CAST5", "IDEA", "RC2", "GOST28147-89", "Kuznyechik",
        "RC4", "ChaCha20", "Salsa20", "XChaCha20", "ChaCha20-Poly1305", "MD4", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA3-224", "SHA3-256",
        "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256", "BLAKE2b", "BLAKE2s", "BLAKE3", "RIPEMD-160", "Whirlpool", "SM3", "Streebog", "HMAC", "CMAC", "GMAC", "Poly1305", "SipHash",
        "PBKDF2", "HKDF", "scrypt", "Argon2i", "Argon2d", "Argon2id", "bcrypt", "KBKDF", "RSA", "DSA", "DH", "ECDH", "ECDSA", "secp256r1", "secp384r1", "secp521r1", "secp256k1",
        "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1", "Curve25519", "X25519", "Curve448", "X448", "Ed25519", "Ed448", "SM2", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA", "Falcon", "X25519MLKEM768", "CTR-DRBG", "HMAC-DRBG", "Hash-DRBG", "TLS-1.0", "TLS-1.1", "TLS-1.2", "TLS-1.3", "SSLv3", "SSH-2", "DTLS"]},
    **{f"mode:{m}": (lambda c, m=m: c.pdict.get("mode") == m) for m in ["ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "XTS", "OCB", "SIV", "KW", "GCM-SIV"]},
    **{f"RSA-{b}": (lambda c, b=b: c.family == "RSA" and c.pdict.get("key_bits") == b) for b in (1024, 2048, 3072, 4096)},
    **{f"DSA-{b}": (lambda c, b=b: c.family == "DSA" and c.pdict.get("key_bits") == b) for b in (1024, 2048)},
    "DH-MODP": lambda c: c.family == "DH" and str(c.pdict.get("group", "")).startswith("modp"),
    "DH-FFDHE": lambda c: c.family == "DH" and str(c.pdict.get("group", "")).startswith("ffdhe"),
    "OS-RNG": lambda c: c.family == "RNG",
}


def known_gaps():
    f = ROOT / "tests" / "known_gaps.txt"
    gaps = {}
    for line in f.read_text(encoding="utf-8").splitlines() if f.exists() else []:
        line = line.strip()
        if line and not line.startswith("#"):
            label, _, why = line.partition("#")
            gaps[label.strip()] = why.strip()
    return gaps


def test_each_spec4_algorithm_appears_in_at_least_three_ground_truth_files(recs, vocab):
    files = defaultdict(set)
    for r in recs:
        for f in r["findings"]:
            if f["usage"] == "config_disabled":
                continue
            for c in vocab.resolve(f["algorithm"], f.get("params")):
                for label, pred in SPEC4.items():
                    if pred(c):
                        files[label].add(r["input_id"])
    gaps = known_gaps()
    under = {l: len(files[l]) for l in SPEC4 if len(files[l]) < 3}
    unexplained = {l: n for l, n in under.items() if l not in gaps}
    stale = [l for l in gaps if l not in under]
    assert not unexplained, f"algorithms in <3 ground-truth files with no entry in tests/known_gaps.txt: {unexplained}"
    assert not stale, f"known_gaps.txt lists labels that are now covered (remove them): {stale}"


def test_each_input_type_in_the_suite_is_known(recs):
    assert {r["type"] for r in recs} <= {"native-elf", "native-pe", "native-macho", "small-app", "go", "rust", "jvm", "android", "dotnet", "python", "javascript", "php", "ruby", "realworld", "config", "key", "cert", "keystore",
                                         "container", "firmware", "negative", "adversarial", "source"}
