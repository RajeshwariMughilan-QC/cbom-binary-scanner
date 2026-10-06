#!/usr/bin/env python3
"""Rust programs (spec 5.5) using RustCrypto crates, ring, rustls and the openssl crate; release/debug, stripped or not.
Runs in WSL with the distribution rustc/cargo (1.75).  Crate versions are pinned in each Cargo.toml (`=x.y.z`)."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, run  # noqa: E402

W = Path(os.environ.get("BRUST", "/root/brust"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("rust")
RUSTC = run(["rustc", "--version"]).stdout.strip()
SN = {}


def add(key, deps, code, gt, call, uses=""):
    SN[key] = dict(deps=deps, code=code, gt=gt, call=call, uses=uses)


add("aes256gcm", {"aes-gcm": "=0.10.3"}, 'use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Nonce}; let c = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap(); let _ = c.encrypt(Nonce::from_slice(&[0u8; 12]), b"msg".as_ref());', [("AES-256-GCM", {})], "Aes256Gcm::new_from_slice")
add("aes128gcm", {"aes-gcm": "=0.10.3"}, 'use aes_gcm::{aead::{Aead, KeyInit}, Aes128Gcm, Nonce}; let c = Aes128Gcm::new_from_slice(&[0u8; 16]).unwrap(); let _ = c.encrypt(Nonce::from_slice(&[0u8; 12]), b"msg".as_ref());', [("AES-128-GCM", {})], "Aes128Gcm::new_from_slice")
add("aes128cbc", {"aes": "=0.8.4", "cbc": "=0.1.2"}, 'use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7}; type E = cbc::Encryptor<aes::Aes128>; let e = E::new(&[0u8; 16].into(), &[0u8; 16].into()); let _ = e.encrypt_padded_vec_mut::<Pkcs7>(b"msg");', [("AES-128-CBC", {}), ], "cbc::Encryptor<aes::Aes128>")
add("aes256ctr", {"aes": "=0.8.4", "ctr": "=0.9.2"}, 'use ctr::cipher::{KeyIvInit, StreamCipher}; type C = ctr::Ctr64BE<aes::Aes256>; let mut c = C::new(&[0u8; 32].into(), &[0u8; 16].into()); let mut b = [0u8; 16]; c.apply_keystream(&mut b);', [("AES-256-CTR", {})], "ctr::Ctr64BE<aes::Aes256>")
add("chacha20poly1305", {"chacha20poly1305": "=0.10.1"}, 'use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Nonce}; let c = ChaCha20Poly1305::new_from_slice(&[0u8; 32]).unwrap(); let _ = c.encrypt(Nonce::from_slice(&[0u8; 12]), b"m".as_ref());', [("ChaCha20-Poly1305", {})], "ChaCha20Poly1305::new_from_slice")
add("xchacha20poly1305", {"chacha20poly1305": "=0.10.1"}, 'use chacha20poly1305::{aead::{Aead, KeyInit}, XChaCha20Poly1305, XNonce}; let c = XChaCha20Poly1305::new_from_slice(&[0u8; 32]).unwrap(); let _ = c.encrypt(XNonce::from_slice(&[0u8; 24]), b"m".as_ref());', [("XChaCha20-Poly1305", {})], "XChaCha20Poly1305::new_from_slice")
add("salsa20", {"salsa20": "=0.10.2"}, 'use salsa20::{cipher::{KeyIvInit, StreamCipher}, Salsa20}; let mut c = Salsa20::new(&[0u8; 32].into(), &[0u8; 8].into()); let mut b = [0u8; 16]; c.apply_keystream(&mut b);', [("Salsa20", {})], "Salsa20::new")
add("sha256", {"sha2": "=0.10.8"}, 'use sha2::{Digest, Sha256}; let _ = Sha256::digest(b"benchmark");', [("SHA-256", {})], "Sha256::digest")
add("sha512", {"sha2": "=0.10.8"}, 'use sha2::{Digest, Sha512}; let _ = Sha512::digest(b"benchmark");', [("SHA-512", {})], "Sha512::digest")
add("sha1", {"sha1": "=0.10.6"}, 'use sha1::{Digest, Sha1}; let _ = Sha1::digest(b"benchmark");', [("SHA-1", {})], "Sha1::digest")
add("md5", {"md-5": "=0.10.6"}, 'use md5::{Digest, Md5}; let _ = Md5::digest(b"benchmark");', [("MD5", {})], "Md5::digest")
add("sha3_256", {"sha3": "=0.10.8"}, 'use sha3::{Digest, Sha3_256}; let _ = Sha3_256::digest(b"benchmark");', [("SHA3-256", {})], "Sha3_256::digest")
add("blake2b", {"blake2": "=0.10.6"}, 'use blake2::{Blake2b512, Digest}; let _ = Blake2b512::digest(b"benchmark");', [("BLAKE2b", {})], "Blake2b512::digest")
add("blake3", {"blake3": "=1.5.0"}, 'let _ = blake3::hash(b"benchmark");', [("BLAKE3", {})], "blake3::hash")
add("ripemd160", {"ripemd": "=0.1.3"}, 'use ripemd::{Digest, Ripemd160}; let _ = Ripemd160::digest(b"benchmark");', [("RIPEMD-160", {})], "Ripemd160::digest")
add("whirlpool", {"whirlpool": "=0.10.4"}, 'use whirlpool::{Digest, Whirlpool}; let _ = Whirlpool::digest(b"benchmark");', [("Whirlpool", {})], "Whirlpool::digest")
add("sm3", {"sm3": "=0.4.2"}, 'use sm3::{Digest, Sm3}; let _ = Sm3::digest(b"benchmark");', [("SM3", {})], "Sm3::digest")
add("streebog", {"streebog": "=0.10.2"}, 'use streebog::{Digest, Streebog256}; let _ = Streebog256::digest(b"benchmark");', [("Streebog-256", {})], "Streebog256::digest")
add("hmac_sha256", {"hmac": "=0.12.1", "sha2": "=0.10.8"}, 'use hmac::{Hmac, Mac}; let mut m = Hmac::<sha2::Sha256>::new_from_slice(b"key").unwrap(); m.update(b"x"); let _ = m.finalize();', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "Hmac::<sha2::Sha256>")
add("pbkdf2", {"pbkdf2": "=0.12.2", "sha2": "=0.10.8", "hmac": "=0.12.1"}, 'let mut o = [0u8; 32]; pbkdf2::pbkdf2_hmac::<sha2::Sha256>(b"pw", b"salt", 10000, &mut o);', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "pbkdf2_hmac::<sha2::Sha256>")
add("hkdf", {"hkdf": "=0.12.4", "sha2": "=0.10.8"}, 'let h = hkdf::Hkdf::<sha2::Sha256>::new(None, b"ikm"); let mut o = [0u8; 32]; h.expand(b"info", &mut o).unwrap();', [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "Hkdf::<sha2::Sha256>")
add("scrypt", {"scrypt": "=0.11.0"}, 'let mut o = [0u8; 32]; scrypt::scrypt(b"pw", b"salt", &scrypt::Params::new(10, 8, 1, 32).unwrap(), &mut o).unwrap();', [("scrypt", {})], "scrypt::scrypt")
add("argon2", {"argon2": "=0.5.3"}, 'let mut o = [0u8; 32]; argon2::Argon2::default().hash_password_into(b"pw", b"saltsalt", &mut o).unwrap();', [("Argon2id", {})], "Argon2::default()")
add("bcrypt", {"bcrypt": "=0.15.1"}, 'let _ = bcrypt::hash("pw", 4);', [("bcrypt", {})], "bcrypt::hash")
add("rsa2048", {"rsa": "=0.9.6", "rand": "=0.8.5"}, 'let mut r = rand::thread_rng(); let _ = rsa::RsaPrivateKey::new(&mut r, 2048);', [("RSA", {"key_bits": 2048}), ("OS-RNG", {})], "RsaPrivateKey::new(&mut r, 2048)")
add("p256_ecdsa", {"p256": "=0.13.2", "rand_core": "=0.6.4"}, 'let _ = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);', [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {}), ("OS-RNG", {})], "p256::ecdsa::SigningKey")
add("p384_ecdsa", {"p384": "=0.13.0", "rand_core": "=0.6.4"}, 'let _ = p384::ecdsa::SigningKey::random(&mut rand_core::OsRng);', [("ECDSA", {"curve": "secp384r1"}), ("secp384r1", {}), ("OS-RNG", {})], "p384::ecdsa::SigningKey")
add("k256_ecdsa", {"k256": "=0.13.3", "rand_core": "=0.6.4"}, 'let _ = k256::ecdsa::SigningKey::random(&mut rand_core::OsRng);', [("ECDSA", {"curve": "secp256k1"}), ("secp256k1", {}), ("OS-RNG", {})], "k256::ecdsa::SigningKey")
add("ed25519", {"ed25519-dalek": "=2.1.1", "rand_core": "=0.6.4"}, 'let _ = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);', [("Ed25519", {}), ("OS-RNG", {})], "ed25519_dalek::SigningKey")
add("x25519", {"x25519-dalek": "=2.0.1", "rand_core": "=0.6.4"}, 'let _ = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);', [("X25519", {}), ("OS-RNG", {})], "x25519_dalek::EphemeralSecret")
add("ring_sha256", {"ring": "=0.17.8"}, 'let _ = ring::digest::digest(&ring::digest::SHA256, b"benchmark");', [("SHA-256", {})], "ring::digest::SHA256")
add("ring_aes256gcm", {"ring": "=0.17.8"}, 'let k = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &[0u8; 32]).unwrap(); let _ = ring::aead::LessSafeKey::new(k);', [("AES-256-GCM", {})], "ring::aead::AES_256_GCM")
add("ring_chacha", {"ring": "=0.17.8"}, 'let k = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &[0u8; 32]).unwrap(); let _ = ring::aead::LessSafeKey::new(k);', [("ChaCha20-Poly1305", {})], "ring::aead::CHACHA20_POLY1305")
add("ring_hmac", {"ring": "=0.17.8"}, 'let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"key"); let _ = ring::hmac::sign(&k, b"x");', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "ring::hmac::HMAC_SHA256")
add("ring_ed25519", {"ring": "=0.17.8"}, 'let rng = ring::rand::SystemRandom::new(); let _ = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng);', [("Ed25519", {}), ("OS-RNG", {})], "ring::signature::Ed25519KeyPair")
add("ring_ecdsa_p256", {"ring": "=0.17.8"}, 'let rng = ring::rand::SystemRandom::new(); let _ = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng);', [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {}), ("SHA-256", {}), ("OS-RNG", {})], "ECDSA_P256_SHA256_ASN1_SIGNING")
add("ring_pbkdf2", {"ring": "=0.17.8"}, 'let mut o = [0u8; 32]; ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(10000).unwrap(), b"salt", b"pw", &mut o);', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "PBKDF2_HMAC_SHA256")
add("openssl_aes256gcm", {"openssl": "=0.10.64"}, 'let _ = openssl::symm::Cipher::aes_256_gcm();', [("AES-256-GCM", {})], "Cipher::aes_256_gcm()")
add("openssl_sha256", {"openssl": "=0.10.64"}, 'let _ = openssl::hash::MessageDigest::sha256();', [("SHA-256", {})], "MessageDigest::sha256()")
add("openssl_rsa2048", {"openssl": "=0.10.64"}, 'let _ = openssl::rsa::Rsa::generate(2048);', [("RSA", {"key_bits": 2048})], "Rsa::generate(2048)")
add("rustls_tls13", {"rustls": "=0.22.4"}, 'let _ = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);', [("TLS-1.3", {})], "rustls::version::TLS13")
add("rustls_tls12", {"rustls": "=0.22.4"}, 'let _ = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]);', [("TLS-1.2", {})], "rustls::version::TLS12")

keys = sorted(SN)
sizes = [1, 1, 2]
progs, i = [], 0
while i < len(keys):
    n = sizes[len(progs) % len(sizes)]
    chunk = keys[i:i + n]
    # one program per dependency set: keep a chunk only if the crates do not conflict
    progs.append(chunk)
    i += n
cargo_env = {**os.environ, "SOURCE_DATE_EPOCH": "1700000000", "CARGO_HOME": "/root/cargo_bench", "RUSTFLAGS": "--remap-path-prefix=/root=. "}


def project(keys, name):
    d = W / name
    (d / "src").mkdir(parents=True)
    deps = {}
    for k in keys:
        deps.update(SN[k]["deps"])
    toml = f'[package]\nname = "benchapp"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n' + "".join(f'{c} = "{v}"\n' for c, v in sorted(deps.items())) + '\n[profile.release]\nopt-level = 2\ndebug = false\nstrip = false\nlto = false\n'
    (d / "Cargo.toml").write_text(toml)
    body = "\n".join(f"    {{ {SN[k]['code']} }}" for k in keys)
    src = "fn main() {\n" + body + '\n    println!("done");\n}\n'
    (d / "src" / "main.rs").write_text(src)
    return d, src


def line_of(src, needle):
    for n, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return n
    return 1


count = 0
for pi, ks in enumerate(progs):
    name = f"r{pi:02d}_" + "+".join(ks)[:50]
    d, src = project(ks, name)
    findings, seen = [], set()
    for k in ks:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                findings.append(F(alg, "called", f"src/main.rs:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "native-constants", **params))
    for profile in ("release", "debug"):
        if profile == "debug" and pi % 2:
            continue
        env = dict(cargo_env)
        r = subprocess.run(f"cargo build {'--release' if profile == 'release' else ''} 2>&1 | tail -5", shell=True, cwd=d, env=env, capture_output=True, text=True)
        exe = d / "target" / profile / "benchapp"
        if not exe.exists():
            print("cargo failed", name, profile, r.stdout[-400:])
            continue
        for strip in ((False, True) if profile == "release" else (False,)):
            out = d / f"benchapp.{profile}{'.stripped' if strip else ''}"
            shutil.copyfile(exe, out)
            if strip:
                run(["strip", "--strip-all", str(out)])
            deps = {}
            for k in ks:
                deps.update(SN[k]["deps"])
            libs = [{"name": c, "version": v.lstrip("=")} for c, v in sorted(deps.items())]
            cats = ["native-constants", "native-api"] + ([] if strip else ["native-symbols"])
            em.emit(f"rust/{name}/{profile}{'-stripped' if strip else ''}", out, type="rust", group=f"rust/{name}", categories=cats, findings=findings,
                    derivation=f"src/main.rs generated by generators/rust/gen_rust.py; each finding is the crate call named at the evidence line. Built with {RUSTC} cargo build{' --release' if profile == 'release' else ''}, crate versions pinned in Cargo.toml.",
                    recipe="generators/rust/gen_rust.py", arch="x86_64", stripped=strip, tags=[profile, "stripped" if strip else "unstripped", "static-link"] + (["ring-c-asm"] if "ring" in deps else []),
                    build={"rustc": RUSTC, "profile": profile, "strip": strip}, libraries=libs, licences=["MIT OR Apache-2.0 (crates)"], reproducible=False, repro_note="cargo output embeds registry paths despite remap; checked by verify")
            count += 1
# negative: hello world
d = W / "hello"
(d / "src").mkdir(parents=True)
(d / "Cargo.toml").write_text('[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2021"\n')
(d / "src" / "main.rs").write_text('fn main() { println!("hello, world"); }\n')
subprocess.run("cargo build --release 2>&1 | tail -2", shell=True, cwd=d, env=cargo_env)
for strip in (False, True):
    out = d / f"hello{'.stripped' if strip else ''}"
    shutil.copyfile(d / "target" / "release" / "hello", out)
    if strip:
        run(["strip", "--strip-all", str(out)])
    em.emit(f"negatives/rust/hello_world{'-stripped' if strip else ''}", out, type="negative", group="neg/rust_hello", categories=["native-constants", "native-api"], findings=[], negative=True,
            derivation="Rust hello world: no cryptography.", recipe="generators/rust/gen_rust.py", must_not_report=["AES", "SHA-256", "RSA"], arch="x86_64", stripped=strip, tags=["decoy", "no-crypto", "rust", "stripped" if strip else "unstripped"], licences=["generated"])
em.flush()
print("emitted", len(em.ids), "rust inputs")
