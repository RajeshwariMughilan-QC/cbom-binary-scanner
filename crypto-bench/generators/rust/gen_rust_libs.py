#!/usr/bin/env python3
"""Rust library and hiding inputs (GAPS.md step 8). Runs in WSL with rustup's Rust 1.86.0 in /root/.cargo/bin (Ubuntu's 1.75 cannot resolve current crate releases).

Crates (pinned, MIT OR Apache-2.0): rsa 0.9.6, p256 0.13.2, ed25519-dalek 2.1.1, x25519-dalek 2.0.1, des 0.8.1 + cbc 0.1.2,
rc4 0.1.0, ml-kem 0.2.1, argon2 0.5.3, pbkdf2 0.12.2, aes-gcm 0.10.3, sha2 0.10.8, md-5 0.10.6 -- the public-key, 3DES,
RC4 and PQC cells the existing Rust set lacks.  One cargo workspace, one binary per app, built --release and RUN
before emission; each app emitted unstripped and stripped (`strip`).
Layer 2 (Rust had only strip): reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5,
ML-KEM-768) as T1, T2 wrappers, T5 base64 key sizes, T7 hand-written SHA-256 (no crate), T8 UPX, T12 hand-written + UPX.
"""
import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter  # noqa: E402
from script_common import Snippets, findings_from  # noqa: E402

W = Path(os.environ.get("BRSLIBGEN", "/root/brslibs"))
CRATES = {"rsa": "0.9.6", "p256": "0.13.2", "ed25519-dalek": "2.1.1", "x25519-dalek": "2.0.1", "des": "0.8.1", "aes": "0.8.4", "cbc": "0.1.2", "rc4": "0.1.0",
          "ml-kem": "0.2.1", "kem": "0.3.0-pre.0", "argon2": "0.5.3", "pbkdf2": "0.12.2", "aes-gcm": "0.10.3", "sha2": "0.10.8", "md-5": "0.10.6", "rand": "0.8.5", "base64": "0.21.7"}
FEATURES = {"p256": ["ecdsa"], "ed25519-dalek": ["rand_core"], "x25519-dalek": ["getrandom"], "pbkdf2": ["simple"], "rsa": ["sha2"]}
CAT = ["native-api", "native-symbols", "native-constants"]
S = Snippets()
S256 = ("SHA-256", {})
USE = {"rsa": ["rsa::RsaPrivateKey", "rsa::{RsaPublicKey, Oaep}", "sha2::Sha256"],   # one name per line so identical imports de-duplicate
       "rsa-sign": ["rsa::RsaPrivateKey", "rsa::pkcs1v15::SigningKey", "rsa::signature::{Signer, SignatureEncoding}", "sha2::Sha256"],
       "p256": ["p256::ecdsa::{SigningKey as P256Key, Signature as P256Sig, signature::Signer as _}", "rand::rngs::OsRng"],
       "ed25519": ["ed25519_dalek::{SigningKey as EdKey, Signer as _}", "rand::rngs::OsRng"], "x25519": ["x25519_dalek::{EphemeralSecret, PublicKey as XPub}", "rand::rngs::OsRng"],
       "3des": ["des::TdesEde3", "cbc::cipher::KeyIvInit"], "aescbc": ["cbc::cipher::KeyIvInit"], "rc4": ["rc4::{Rc4, KeyInit, StreamCipher, consts::U16}"],
       "mlkem": ["ml_kem::{MlKem768, KemCore, kem::Encapsulate}", "rand::rngs::OsRng"],
       "argon2": ["argon2::{Argon2, PasswordHasher, password_hash::SaltString}", "rand::rngs::OsRng"], "pbkdf2": ["sha2::Sha256"]}
S.add("r_rsa_oaep", ["rsa"], "let mut rng = rand::thread_rng(); let k = RsaPrivateKey::new(&mut rng, 2048).unwrap(); let _ = RsaPublicKey::from(&k).encrypt(&mut rng, Oaep::new::<Sha256>(), b\"m\").unwrap();",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "RsaPrivateKey::new(&mut rng, 2048)")
S.add("r_rsa_sign", ["rsa-sign"], "let mut rng = rand::thread_rng(); let k = RsaPrivateKey::new(&mut rng, 1024).unwrap(); let _ = SigningKey::<Sha256>::new(k).sign(b\"m\").to_vec();",
      [("RSA", {"key_bits": 1024, "padding": "PKCS1"}), S256], "RsaPrivateKey::new(&mut rng, 1024)")
S.add("r_p256", ["p256"], "let sk = P256Key::random(&mut OsRng); let _s: P256Sig = sk.sign(b\"m\");", [("ECDSA", {"curve": "secp256r1"}), S256], "P256Key::random(")
S.add("r_ed25519", ["ed25519"], "let _ = EdKey::generate(&mut OsRng).sign(b\"m\");", [("Ed25519", {})], "EdKey::generate(")
S.add("r_x25519", ["x25519"], "let a = EphemeralSecret::random_from_rng(OsRng); let _ = XPub::from(&a);", [("X25519", {})], "EphemeralSecret::random_from_rng(")
S.add("r_3des", ["3des"], "let _ = cbc::Encryptor::<TdesEde3>::new(&[0u8; 24].into(), &[0u8; 8].into());", [("3DES", {"mode": "CBC"})], "cbc::Encryptor::<TdesEde3>")
S.add("r_aes128cbc", ["aescbc"], "let _ = cbc::Encryptor::<aes::Aes128>::new(&[0u8; 16].into(), &[0u8; 16].into());", [("AES-128-CBC", {})], "cbc::Encryptor::<aes::Aes128>")
S.add("r_rc4", ["rc4"], "let mut c = Rc4::<U16>::new(&[0u8; 16].into()); let mut b = [0u8; 4]; c.apply_keystream(&mut b);", [("RC4", {})], "Rc4::<U16>::new(")
S.add("r_mlkem", ["mlkem"], "let (_dk, ek) = MlKem768::generate(&mut OsRng); let _ = ek.encapsulate(&mut OsRng).unwrap();", [("ML-KEM-768", {})], "MlKem768::generate(")
S.add("r_argon2", ["argon2"], "let _ = Argon2::default().hash_password(b\"pw\", &SaltString::generate(&mut OsRng)).unwrap();", [("Argon2id", {})], "Argon2::default()")
S.add("r_pbkdf2", ["pbkdf2"], "let mut out = [0u8; 32]; pbkdf2::pbkdf2_hmac::<Sha256>(b\"pw\", b\"salt\", 4096, &mut out);", [("PBKDF2", {"hash": "SHA-256"}), S256], "pbkdf2_hmac::<Sha256>(")
CRATE_OF = {"rsa": ["rsa", "sha2", "rand"], "rsa-sign": ["rsa", "sha2", "rand"], "p256": ["p256", "rand"], "ed25519": ["ed25519-dalek", "rand"], "x25519": ["x25519-dalek", "rand"],
            "3des": ["des", "cbc"], "aescbc": ["aes", "cbc"], "rc4": ["rc4"], "mlkem": ["ml-kem", "rand"], "argon2": ["argon2", "rand"], "pbkdf2": ["pbkdf2", "sha2"]}


def rsrc(keys=None, body=None, uses=(), extra=""):
    us = []
    for lib in (S.libs_of(keys) if keys else []):
        us += [u for u in USE[lib] if u not in us]
    us += [u for u in uses if u not in us]
    lines = ["// generated by generators/rust/gen_rust_libs.py (crypto-bench); every call below is expected in the answer key", "#![allow(unused_imports, unused_variables)]"]
    lines += [f"use {u};" for u in us] + ([extra] if extra else []) + ["", "fn main() {"]
    lines += ["    " + S[k]["code"] for k in keys or []] + ["    " + b for b in body or []] + ["    println!(\"ok\");", "}", ""]
    return "\n".join(lines)


def sh(cmd, cwd, timeout=3600, check=True):
    r = subprocess.run(["bash", "-c", cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout, env=dict(os.environ, HOME="/root", SOURCE_DATE_EPOCH="1700000000", PATH="/root/.cargo/bin:" + os.environ["PATH"]))   # rustup 1.86.0
    if check and r.returncode:
        raise RuntimeError(f"failed in {cwd}: {cmd}\n{r.stdout[-2500:]}\n{r.stderr[-4000:]}")
    return r


def b64(s):
    return base64.b64encode(s.encode()).decode()


RSA_OAEP = {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}
REF_USES = ["aes_gcm::{Aes256Gcm, KeyInit as _, aead::Aead}", "rsa::{RsaPrivateKey, RsaPublicKey, Oaep}", "sha2::{Sha256, Digest}", "md5::Md5",
            "p256::ecdsa::{SigningKey as P256Key, Signature as P256Sig, signature::Signer as _}", "ml_kem::{MlKem768, KemCore, kem::Encapsulate}", "rand::rngs::OsRng"]
T1_BODY = ["let g = Aes256Gcm::new(&[0u8; 32].into()); let _ = g.encrypt(&[0u8; 12].into(), b\"m\".as_ref()).unwrap();",
           "let mut rng = rand::thread_rng(); let k = RsaPrivateKey::new(&mut rng, 2048).unwrap(); let _ = RsaPublicKey::from(&k).encrypt(&mut rng, Oaep::new::<Sha256>(), b\"m\").unwrap();",
           "let sk = P256Key::random(&mut OsRng); let _s: P256Sig = sk.sign(b\"m\");",
           "let _ = Sha256::digest(b\"m\");", "let _ = Md5::digest(b\"m\");",
           "let (_dk, ek) = MlKem768::generate(&mut OsRng); let _ = ek.encapsulate(&mut OsRng).unwrap();"]
REF_TABLE = [("AES-256-GCM", {}, "Aes256Gcm::new("), ("RSA", RSA_OAEP, "RsaPrivateKey::new(&mut rng, 2048)"), ("ECDSA", {"curve": "secp256r1"}, "P256Key::random("),
             ("SHA-256", {}, "Sha256::digest("), ("MD5", {}, "Md5::digest("), ("ML-KEM-768", {}, "MlKem768::generate(")]
T2_EXTRA = ("fn gcm(n: usize) { let k = vec![0u8; n]; let g = Aes256Gcm::new_from_slice(&k).unwrap(); let _ = g.encrypt(&[0u8; 12].into(), b\"m\".as_ref()).unwrap(); }\n"
            "fn rsa_oaep(bits: usize) { let mut rng = rand::thread_rng(); let k = RsaPrivateKey::new(&mut rng, bits).unwrap(); let _ = RsaPublicKey::from(&k).encrypt(&mut rng, Oaep::new::<Sha256>(), b\"m\").unwrap(); }\n"
            "fn sign_p256() { let sk = P256Key::random(&mut OsRng); let _s: P256Sig = sk.sign(b\"m\"); }\n"
            "fn sha(b: &[u8]) { let _ = Sha256::digest(b); }\nfn md(b: &[u8]) { let _ = Md5::digest(b); }\n"
            "fn kem() { let (_dk, ek) = MlKem768::generate(&mut OsRng); let _ = ek.encapsulate(&mut OsRng).unwrap(); }")
T7_EXTRA = r'''const K: [u32; 64] = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d,
    0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
/// from-scratch SHA-256 of a single-block message (no crate)
fn my_sha256(msg: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut blk = [0u8; 64]; blk[..msg.len()].copy_from_slice(msg); blk[msg.len()] = 0x80;
    blk[56..].copy_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
    let mut w = [0u32; 64];
    for i in 0..16 { w[i] = u32::from_be_bytes([blk[4 * i], blk[4 * i + 1], blk[4 * i + 2], blk[4 * i + 3]]); }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    for i in 0..64 {
        let t1 = hh.wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)).wrapping_add((e & f) ^ (!e & g)).wrapping_add(K[i]).wrapping_add(w[i]);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
    }
    for (x, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *x = x.wrapping_add(v); }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() { out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes()); }
    out
}'''


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "src" / "bin").mkdir(parents=True)
    rustv = sh("rustc --version", W).stdout.strip()
    deps = "\n".join(f'{c} = {{ version = "={v}"' + (f', features = {FEATURES[c]!r}'.replace("'", '"') if c in FEATURES else "") + " }" for c, v in CRATES.items())
    (W / "Cargo.toml").write_text(f'[package]\nname = "bench"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n{deps}\n\n[profile.release]\nopt-level = 2\ndebug = false\n')
    apps = {}
    for pi, ks in enumerate(S.programs(sizes=(1, 2, 1, 2))):
        name = f"rl{pi:02d}_" + "_".join(k[2:] for k in ks)[:50]
        apps[name] = (ks, rsrc(ks))
    srcs = {"t1": rsrc(body=T1_BODY, uses=REF_USES), "t2": rsrc(body=["gcm(32);", "rsa_oaep(2048);", "sign_p256();", "sha(b\"m\");", "md(b\"m\");", "kem();"], uses=REF_USES, extra=T2_EXTRA),
            "t5": rsrc(body=["use base64::Engine as _; let d = |s: &str| String::from_utf8(base64::engine::general_purpose::STANDARD.decode(s).unwrap()).unwrap();",
                             f"let n: usize = d(\"{b64('32')}\").parse().unwrap(); let k = vec![0u8; n]; let g = Aes256Gcm::new_from_slice(&k).unwrap(); let _ = g.encrypt(&[0u8; 12].into(), b\"m\".as_ref()).unwrap();",
                             f"let bits: usize = d(\"{b64('2048')}\").parse().unwrap(); let mut rng = rand::thread_rng(); let k = RsaPrivateKey::new(&mut rng, bits).unwrap(); "
                             "let _ = RsaPublicKey::from(&k).encrypt(&mut rng, Oaep::new::<Sha256>(), b\"m\").unwrap();"] + T1_BODY[2:], uses=REF_USES),
            "t7": rsrc(body=["let _ = my_sha256(b\"m\");"], extra=T7_EXTRA)}
    for name, (ks, src) in apps.items():
        (W / "src" / "bin" / f"{name}.rs").write_text(src)
    NEGS = {"neg_strings_only": (rsrc(body=['let help = "usage: tool [--cipher aes-256-gcm] [--hash sha256] (ignored; the server does the crypto)";', 'println!("{}", help.len());']),
                                 ["AES", "SHA-256", "RSA"], ["documentation-strings", "decoy"]),
            "neg_lookalikes": (rsrc(body=['let mut c: u32 = 0xffff_ffff; for b in b"m" { c ^= *b as u32; for _ in 0..8 { c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 }; } }',
                                          'use base64::Engine as _; let x = b"m".iter().fold(0u8, |a, b| a ^ b);',
                                          'println!("{} {} {}", !c, base64::engine::general_purpose::STANDARD.encode(b"m"), x);']),
                               ["CRC32", "AES", "RC4", "SHA-256"], ["crc-table", "decoy"])}
    for name, (src, _, _) in NEGS.items():
        (W / "src" / "bin" / f"{name}.rs").write_text(src)
    for t, src in srcs.items():
        (W / "src" / "bin" / f"hid_{t}.rs").write_text(src)
    print(f"cargo build --release ({len(apps)} apps + {len(srcs)} hiding variants) ...", flush=True)
    sh("cargo build --release --bins -q 2> build.log || (tail -60 build.log; exit 1)", W, timeout=7200)
    R = W / "target" / "release"
    for b in list(apps) + [f"hid_{t}" for t in srcs] + list(NEGS):
        r = sh(f"./{b}", R, check=False)
        if r.returncode or "ok" not in r.stdout:
            raise RuntimeError(f"RUN {b}: {(r.stdout + r.stderr)[-800:]}")
        sh(f"cp {b} {b}.stripped && strip {b}.stripped", R)
    sh("cp hid_t1.stripped t8_upx && upx -q --best t8_upx > /dev/null && ./t8_upx | grep -q ok && cp hid_t7.stripped t12_upx && upx -q --best t12_upx > /dev/null && ./t12_upx | grep -q ok", R)
    em = Emitter("rust_libs")
    for name, (ks, src) in apps.items():
        crates = sorted({c for l in S.libs_of(ks) for c in CRATE_OF[l]})
        for tag, f in (("unstripped", R / name), ("stripped", R / f"{name}.stripped")):
            em.emit(f"rust/libs/{name}.{tag}", f, type="rust", group=f"rslib/{name}", categories=CAT, findings=S.findings(ks, src, f"src/bin/{name}.rs", "native-api"),
                    libraries=[{"name": c, "version": CRATES[c]} for c in crates if c not in ("rand", "sha2")], licences=["generated"] + [f"{c} {CRATES[c]} (MIT OR Apache-2.0)" for c in crates],
                    arch="x86_64", stripped=tag == "stripped", recipe=f"generators/rust/gen_rust_libs.py (cargo build --release, {rustv}" + ("; strip" if tag == "stripped" else "") + "; run before emission)",
                    derivation="Program generated from snippet templates, built against the pinned crates and run; each finding is the call at the evidence line.",
                    build={"profile": "release", "rustc": rustv, "strip": tag == "stripped"}, tags=["release", "static-link", tag])

    def emit(rel, path, table, src, tags, how, derivation=None):
        fname = f"src/bin/hid_{rel.split('_')[0]}.rs"
        em.emit(f"rust/hiding/{rel}", path, type="rust", group="rslib/hiding_ref", categories=CAT, findings=findings_from(table, src, fname, "native-api"), libraries=[],
                licences=["generated"], arch="x86_64", tags=tags + ["release", "static-link"], recipe=f"generators/rust/gen_rust_libs.py (hiding reference app; {rustv})",
                derivation=derivation or f"Reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) {how}; the same calls are expected.")

    same = [(a, p, "same calls as rust/hiding/t1_plain (transformed)") for a, p, _ in REF_TABLE]
    emit("t1_plain", R / "hid_t1", REF_TABLE, srcs["t1"], ["unstripped"], "in plain view")
    emit("t2_wrappers", R / "hid_t2", [("AES-256-GCM", {}, "gcm(32)"), ("RSA", RSA_OAEP, "rsa_oaep(2048)"), ("ECDSA", {"curve": "secp256r1"}, "fn sign_p256()"),
                                       ("SHA-256", {}, "fn sha("), ("MD5", {}, "fn md("), ("ML-KEM-768", {}, "fn kem()")], srcs["t2"], ["wrapper", "unstripped"],
         "with every call going through the program's own wrapper functions")
    emit("t5_base64_sizes", R / "hid_t5", [("AES-256-GCM", {}, b64("32")), ("RSA", RSA_OAEP, b64("2048")), ("ECDSA", {"curve": "secp256r1"}, "P256Key::random("),
                                           ("SHA-256", {}, "Sha256::digest("), ("MD5", {}, "Md5::digest("), ("ML-KEM-768", {}, "MlKem768::generate(")], srcs["t5"],
         ["encoded-strings", "unstripped"], "with the AES and RSA key sizes base64-encoded")
    emit("t7_handwritten_sha256", R / "hid_t7", [("SHA-256", {}, "fn my_sha256(")], srcs["t7"], ["custom-implementation", "unstripped"], "",
         derivation="From-scratch SHA-256 in Rust (no crypto crate); only its constants and structure reveal it.")
    emit("t8_upx", R / "t8_upx", same, "", ["upx", "packed", "stripped"], "stripped and packed with UPX --best")
    emit("t12_handwritten_upx", R / "t12_upx", [("SHA-256", {}, "same function as rust/hiding/t7_handwritten_sha256")], "", ["custom-implementation", "upx", "packed", "stripped"], "",
         derivation="The from-scratch SHA-256 program, stripped and packed with UPX --best (two techniques stacked).")
    for name, (src, decoys, tags) in NEGS.items():
        em.emit(f"negatives/rust/{name[4:]}", R / name, type="negative", group=f"neg/rslib_{name}", categories=CAT, findings=[], negative=True, must_not_report=decoys,
                derivation=f"Rust program with no cryptography ({rustv}); its only crypto-looking content is " + ("strings" if "strings" in name else "a hand-written CRC32, base64 and XOR") + ".",
                recipe="generators/rust/gen_rust_libs.py", arch="x86_64", tags=tags + ["release", "static-link", "unstripped"], licences=["generated"])
    # ---- layer 3: the same programs for other targets (cargo-zigbuild 0.19.8 + zig 0.13.0); cross builds are not run here
    CROSS = {"aarch64-unknown-linux-gnu": ("aarch64", ""), "armv7-unknown-linux-gnueabihf": ("armv7", ""), "x86_64-pc-windows-gnu": ("x86_64", ".exe"),
             "x86_64-apple-darwin": ("x86_64", ""), "aarch64-apple-darwin": ("aarch64", "")}
    cross_bins = ["hid_t1"] + list(apps)[:2]
    for target, (arch, ext) in CROSS.items():
        sh(f"PATH=/root/tools/zig-linux-x86_64-0.13.0:$PATH cargo zigbuild --release -q --target {target} " + " ".join(f"--bin {b}" for b in cross_bins) + " 2> cross.log || (tail -40 cross.log; exit 1)", W)
        for b in cross_bins:
            ks, src = (None, srcs["t1"]) if b == "hid_t1" else apps[b]
            fs = findings_from(REF_TABLE, src, "src/bin/hid_t1.rs", "native-api") if b == "hid_t1" else S.findings(ks, src, f"src/bin/{b}.rs", "native-api")
            em.emit(f"rust/cross/{target}/{b}{ext}", W / "target" / target / "release" / f"{b}{ext}", type="rust", group=f"rslib/{b}" if b != "hid_t1" else "rslib/hiding_ref",
                    categories=CAT, findings=fs, libraries=[], licences=["generated", "crates: MIT OR Apache-2.0"], arch=arch, stripped=False,
                    recipe=f"generators/rust/gen_rust_libs.py (cargo zigbuild --release --target {target}, {rustv}; cross-compiled, not run -- the x86_64 build of the same source was run)",
                    derivation="The same program as the x86_64 Linux input, cross-compiled; each finding is the call at the evidence line.",
                    build={"profile": "release", "rustc": rustv, "target": target}, tags=["release", "static-link", "unstripped", target.split("-")[2]])
    em.flush()
    print("emitted", len(em.ids), "rust library inputs")


if __name__ == "__main__":
    main()
