#!/usr/bin/env python3
"""Ruby inputs (GAPS.md step 3).

Libraries: openssl (Ruby 3.3, OpenSSL 3.5: incl. ML-KEM-768 / ML-DSA-65 via OpenSSL::PKey.generate_key), digest,
securerandom, rbnacl 7.1.2 (libsodium), jwt 3.3.0, bcrypt 3.1.22 -- in the image built from generators/ruby/Dockerfile.
RC4 is disabled in this OpenSSL build, so Ruby inputs carry no RC4 (stated, not hidden).

Layer 1: apps from snippet tables, run before emission; library apps also packed as a .gem.
Layer 2: reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) per
hiding technique: T1, T2 wrappers, T3 names in config.json (gem), T4 const_get/public_send, T5 base64 names,
T6 Ripper-based obfuscation (hex-escaped strings, comments removed), T8 .gem, T12 obfuscated .gem.
Layer 6: hello world, names only in comments/strings, look-alikes (Zlib.crc32, base64, XOR, rand).
"""
import base64
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter  # noqa: E402
from script_common import Snippets, docker, findings_from, present  # noqa: E402

ROOT = HERE.parent.parent
W = Path(os.environ.get("BRBGEN", ROOT / "build" / "ruby_work"))
IMG = "crypto-bench-ruby:1"
GEMS = {"rbnacl": "7.1.2", "jwt": "3.3.0", "bcrypt": "3.1.22"}
LICENCE = {"rbnacl": "MIT", "jwt": "MIT", "bcrypt": "MIT"}
CAT = ["ruby-api"]
REQUIRE = {"openssl": "require 'openssl'", "digest": "require 'digest'", "securerandom": "require 'securerandom'",
           "rbnacl": "require 'rbnacl'", "jwt": "require 'jwt'", "bcrypt": "require 'bcrypt'"}

S = Snippets()
S256 = ("SHA-256", {})
Z = lambda n: f'("\\0" * {n}).b'  # noqa: E731  (binary strings: rbnacl rejects UTF-8)
for name, key, iv, gt in [("aes-128-cbc", 16, 16, ("AES-128-CBC", {})), ("aes-256-gcm", 32, 12, ("AES-256-GCM", {})),
                          ("chacha20-poly1305", 32, 12, ("ChaCha20-Poly1305", {})), ("des-ede3-cbc", 24, 8, ("3DES", {"mode": "CBC"}))]:
    S.add("o_" + name.replace("-", ""), ["openssl"], f"c = OpenSSL::Cipher.new('{name}'); c.encrypt; c.key = {Z(key)}; c.iv = {Z(iv)}; c.update('m') + c.final",
          [gt], f"OpenSSL::Cipher.new('{name}')")
S.add("o_rsa_oaep", ["openssl"], "rk = OpenSSL::PKey::RSA.new(2048); rk.encrypt('m', 'rsa_padding_mode' => 'oaep', 'rsa_oaep_md' => 'sha256')",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "OpenSSL::PKey::RSA.new(2048)")
S.add("o_rsa1024_sign", ["openssl"], "OpenSSL::PKey::RSA.new(1024).sign('SHA256', 'm')", [("RSA", {"key_bits": 1024, "padding": "PKCS1"}), S256], "OpenSSL::PKey::RSA.new(1024)")
S.add("o_ecdsa", ["openssl"], "OpenSSL::PKey::EC.generate('prime256v1').sign('SHA256', 'm')", [("ECDSA", {"curve": "secp256r1"}), S256], "EC.generate('prime256v1')")
S.add("o_ed25519", ["openssl"], "OpenSSL::PKey.generate_key('ED25519').sign(nil, 'm')", [("Ed25519", {})], "generate_key('ED25519')")
S.add("o_x25519", ["openssl"], "OpenSSL::PKey.generate_key('X25519')", [("X25519", {})], "generate_key('X25519')")
S.add("o_dh", ["openssl"], "OpenSSL::PKey.generate_key('DH', 'group' => 'ffdhe2048')", [("DH", {"group": "ffdhe2048"})], "'group' => 'ffdhe2048'")
S.add("o_mlkem", ["openssl"], "OpenSSL::PKey.generate_key('ML-KEM-768')", [("ML-KEM-768", {})], "generate_key('ML-KEM-768')")
S.add("o_mldsa", ["openssl"], "OpenSSL::PKey.generate_key('ML-DSA-65').sign(nil, 'm')", [("ML-DSA-65", {})], "generate_key('ML-DSA-65')")
for cls, g in [("MD5", "MD5"), ("SHA256", "SHA-256"), ("SHA512", "SHA-512")]:
    S.add("o_digest_" + cls.lower(), ["openssl"], f"OpenSSL::Digest.new('{cls}').digest('m')", [(g, {})], f"OpenSSL::Digest.new('{cls}')")
S.add("o_sha3", ["openssl"], "OpenSSL::Digest.new('SHA3-256').digest('m')", [("SHA3-256", {})], "OpenSSL::Digest.new('SHA3-256')")
S.add("o_hmac", ["openssl"], "OpenSSL::HMAC.hexdigest('SHA256', 'key', 'm')", [("HMAC", {"hash": "SHA-256"}), S256], "OpenSSL::HMAC.hexdigest('SHA256'")
S.add("o_pbkdf2", ["openssl"], "OpenSSL::KDF.pbkdf2_hmac('pw', salt: 'salt', iterations: 100_000, length: 32, hash: 'sha256')",
      [("PBKDF2", {"hash": "SHA-256"}), S256], "OpenSSL::KDF.pbkdf2_hmac(")
S.add("o_hkdf", ["openssl"], "OpenSSL::KDF.hkdf('key', salt: 'salt', info: 'i', length: 32, hash: 'SHA256')", [("HKDF", {"hash": "SHA-256"}), S256], "OpenSSL::KDF.hkdf(")
S.add("o_scrypt", ["openssl"], "OpenSSL::KDF.scrypt('pw', salt: 'salt', N: 16_384, r: 8, p: 1, length: 32)", [("scrypt", {})], "OpenSSL::KDF.scrypt(")
S.add("o_tls12", ["openssl"], "ctx = OpenSSL::SSL::SSLContext.new; ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION", [("TLS-1.2", {})], "TLS1_2_VERSION")
S.add("r_random", ["securerandom"], "SecureRandom.random_bytes(32)", [("OS-RNG", {})], "SecureRandom.random_bytes(32)")
for cls, g in [("MD5", "MD5"), ("SHA1", "SHA-1"), ("SHA256", "SHA-256"), ("SHA512", "SHA-512"), ("RMD160", "RIPEMD-160")]:
    S.add("d_" + cls.lower(), ["digest"], f"Digest::{cls}.hexdigest('m')", [(g, {})], f"Digest::{cls}.hexdigest(")
S.add("n_box", ["rbnacl"], "RbNaCl::PrivateKey.generate", [("X25519", {})], "RbNaCl::PrivateKey.generate")
S.add("n_secretbox", ["rbnacl"], f"RbNaCl::SecretBox.new({Z(32)}).encrypt({Z(24)}, 'm')", [("XSalsa20-Poly1305", {})], "RbNaCl::SecretBox.new(")
S.add("n_sign", ["rbnacl"], "RbNaCl::SigningKey.generate.sign('m')", [("Ed25519", {})], "RbNaCl::SigningKey.generate")
S.add("n_aead", ["rbnacl"], f"RbNaCl::AEAD::ChaCha20Poly1305IETF.new({Z(32)}).encrypt({Z(12)}, 'm', '')", [("ChaCha20-Poly1305", {})], "ChaCha20Poly1305IETF.new(")
S.add("n_blake2b", ["rbnacl"], "RbNaCl::Hash.blake2b('m')", [("BLAKE2b", {})], "RbNaCl::Hash.blake2b(")
S.add("n_sha256", ["rbnacl"], "RbNaCl::Hash.sha256('m')", [("SHA-256", {})], "RbNaCl::Hash.sha256(")
S.add("n_argon2", ["rbnacl"], f"RbNaCl::PasswordHash.argon2id('pw', {Z(16)}, 2, 2**16, 32)", [("Argon2id", {})], "PasswordHash.argon2id(")
S.add("j_hs256", ["jwt"], "JWT.encode({ a: 1 }, 'k' * 32, 'HS256')", [("HMAC", {"hash": "SHA-256"}), S256], "'HS256'")
S.add("j_rs256", ["jwt", "openssl"], "JWT.encode({ a: 1 }, OpenSSL::PKey::RSA.new(2048), 'RS256')", [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "'RS256'")
S.add("j_es256", ["jwt", "openssl"], "JWT.encode({ a: 1 }, OpenSSL::PKey::EC.generate('prime256v1'), 'ES256')", [("ECDSA", {"curve": "secp256r1"}), S256], "'ES256'")
S.add("b_bcrypt", ["bcrypt"], "BCrypt::Password.create('pw', cost: 10)", [("bcrypt", {})], "BCrypt::Password.create(")

GEM_OF = {"rbnacl": "rbnacl", "jwt": "jwt", "bcrypt": "bcrypt"}
LIB_PRESENT = {"rbnacl": ["XDH", "EdDSA", "Salsa", "ChaCha", "Poly1305", "BLAKE2", "SHA-2", "Argon2", "scrypt", "HMAC", "AES"],
               "jwt": ["HMAC", "RSA", "ECDSA", "EdDSA", "SHA-2"], "bcrypt": ["bcrypt", "Blowfish"]}


def mksource(keys, body=None, extra_requires=()):
    libs = S.libs_of(keys) if body is None or keys else []
    reqs = [REQUIRE[l] for l in sorted(set(libs) | set(extra_requires))]
    lines = ["# generated by generators/ruby/gen_ruby.py (crypto-bench); every call below is expected in the answer key"] + reqs + ["", "def main"]
    for k in keys if body is None else []:
        lines.append("  " + S[k]["code"])
    for b in body or []:
        lines.append("  " + b)
    lines += ["end", "", "main", "puts 'ok'", ""]
    return "\n".join(lines)


GEMSPEC = """Gem::Specification.new do |s|
  s.name = 'cbapp'
  s.version = '1.0.0'
  s.summary = 'crypto-bench generated program'
  s.authors = ['crypto-bench']
  s.license = 'MIT'
  s.files = Dir['lib/**/*.rb'] + Dir['config.json']
  s.bindir = 'bin'
  s.executables = ['cbapp']
end
"""

OBFUSCATOR = r'''# Ripper-based Ruby obfuscator written for crypto-bench: removes comments, turns every single-quoted string into a
# double-quoted string of \x escapes. Usage: ruby obf.rb in.rb out.rb
require 'ripper'
out = +''; in_sq = false
Ripper.lex(File.read(ARGV[0])).each do |(_, type, tok, _)|
  case type
  when :on_comment then out << "\n"
  when :on_tstring_beg then in_sq = (tok == "'"); out << (in_sq ? '"' : tok)
  when :on_tstring_end then out << (in_sq ? '"' : tok); in_sq = false
  when :on_tstring_content then out << (in_sq ? tok.gsub("\\'", "'").bytes.map { |b| format('\\x%02x', b) }.join : tok)
  else out << tok
  end
end
File.write(ARGV[1], out)
'''


def b64(s):
    return base64.b64encode(s.encode()).decode()


def gem_dir(dst: Path, src: str, config=None):
    (dst / "lib").mkdir(parents=True)
    (dst / "bin").mkdir()
    (dst / "lib" / "cbapp.rb").write_text(src.replace("main\nputs 'ok'", "main if __FILE__ == $PROGRAM_NAME || defined?(CBAPP_RUN)\nputs 'ok'"), encoding="utf-8", newline="\n")
    (dst / "bin" / "cbapp").write_text("#!/usr/bin/env ruby\nCBAPP_RUN = true\nrequire_relative '../lib/cbapp'\n", encoding="utf-8", newline="\n")
    (dst / "cbapp.gemspec").write_text(GEMSPEC, encoding="utf-8", newline="\n")
    if config:
        (dst / "config.json").write_text(json.dumps(config, indent=1) + "\n", encoding="utf-8", newline="\n")


def build_gem(rel_dir: str, out_rel: str):
    docker(W, IMG, f"cd {rel_dir} && gem build -q cbapp.gemspec -o /w/{out_rel} > /dev/null && cd /w && ruby {rel_dir}/bin/cbapp | grep -q ok")


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "apps").mkdir(parents=True)
    (W / "obf.rb").write_text(OBFUSCATOR, encoding="utf-8", newline="\n")
    ruby_v = docker(W, IMG, "ruby -ropenssl -e 'print RUBY_VERSION, \" \", OpenSSL::OPENSSL_LIBRARY_VERSION'").stdout.strip()
    em = Emitter("ruby")
    plan = []
    for pi, ks in enumerate(S.programs()):
        name = f"rb{pi:02d}_" + "+".join(ks)[:60]
        (W / "apps" / name).mkdir()
        (W / "apps" / name / "app.rb").write_text(mksource(ks), encoding="utf-8", newline="\n")
        plan.append((pi, name, ks))
    print(f"{len(plan)} apps; running every program ...", flush=True)
    r = docker(W, IMG, "fail=0; for f in apps/*/app.rb; do out=$(timeout 300 ruby \"$f\" 2>&1) || { echo \"FAIL $f: $out\" | tail -c 800; fail=1; }; "
                       "echo \"$out\" | grep -q '^ok' || { echo \"NO-OK $f: $out\" | tail -c 800; fail=1; }; done; exit $fail", check=False, timeout=7200)
    if r.returncode:
        raise RuntimeError("generated Ruby programs failed:\n" + r.stdout[-6000:] + r.stderr[-2000:])
    (W / "gems").mkdir()
    gem_done = set()
    for pi, name, ks in plan:
        src = (W / "apps" / name / "app.rb").read_text(encoding="utf-8")
        libs = sorted({GEM_OF[l] for l in S.libs_of(ks) if l in GEM_OF})
        common = dict(group=f"rb/{name}", categories=CAT, libraries=[{"name": l, "version": GEMS[l]} for l in libs],
                      licences=["generated"] + [f"{l} ({LICENCE[l]})" for l in libs])
        em.emit(f"ruby/src/{name}.rb", W / "apps" / name / "app.rb", type="ruby", findings=S.findings(ks, src, "app.rb", "ruby-api"),
                recipe=f"generators/ruby/gen_ruby.py (run with Ruby {ruby_v})",
                derivation="Program generated from snippet templates and executed in Ruby before emission; each finding is the call at the evidence line.",
                tags=["source-script"], **common)
        if [l for l in libs if l not in gem_done] or pi % 6 == 0:
            gem_dir(W / "gem_src" / name, src)
            build_gem(f"gem_src/{name}", f"gems/{name}.gem")
            gsrc = (W / "gem_src" / name / "lib" / "cbapp.rb").read_text(encoding="utf-8")
            em.emit(f"ruby/gem/{name}.gem", W / "gems" / f"{name}.gem", type="ruby", findings=S.findings(ks, gsrc, "lib/cbapp.rb", "ruby-api"),
                    recipe="generators/ruby/gen_ruby.py (gem build)", derivation="The program packaged as a .gem (lib/cbapp.rb + bin/cbapp); the program's calls are expected.",
                    tags=["gem"], **common)
            gem_done.update(libs)
    hiding(em, ruby_v)
    negatives(em)
    em.flush()
    print("emitted", len(em.ids), "ruby inputs")


REF = ["o_aes256gcm", "o_rsa_oaep", "o_ecdsa", "o_digest_sha256", "o_digest_md5", "o_mlkem"]
REF_TABLE = [(a, p, S[k]["needle"]) for k in REF for a, p in S[k]["gt"]]
RSA_OAEP = {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}


def hiding(em, ruby_v):
    H = W / "hid"
    H.mkdir()
    for t in ("t1", "t2", "t3", "t4", "t5", "t6"):
        (H / t).mkdir()
    t1 = mksource(REF)
    (H / "t1" / "app.rb").write_text(t1, encoding="utf-8", newline="\n")
    t2 = mksource([], body=["make_cipher('aes-256-gcm', 32, 12)", "rk = make_key(:rsa, 2048)",
                            "rk.encrypt('m', 'rsa_padding_mode' => 'oaep', 'rsa_oaep_md' => 'sha256')", "make_key(:ec, 'prime256v1').sign('SHA256', 'm')",
                            "digest_of('SHA256')", "digest_of('MD5')", "OpenSSL::PKey.generate_key(kem_name)"], extra_requires=["openssl"]).replace("def main", "\n".join([
        "def make_cipher(name, klen, ivlen) = OpenSSL::Cipher.new(name).tap { |c| c.encrypt; c.key = \"\\0\" * klen; c.iv = \"\\0\" * ivlen }",
        "def make_key(kind, arg) = kind == :rsa ? OpenSSL::PKey::RSA.new(arg) : OpenSSL::PKey::EC.generate(arg)",
        "def digest_of(name) = OpenSSL::Digest.new(name).digest('m')", "def kem_name = 'ML-KEM-768'", "", "def main"]), 1)
    (H / "t2" / "app.rb").write_text(t2, encoding="utf-8", newline="\n")
    cfg = {"cipher": "aes-256-gcm", "rsa_bits": 2048, "oaep_md": "sha256", "curve": "prime256v1", "sign": "SHA256", "hashes": ["SHA256", "MD5"], "kem": "ML-KEM-768"}
    t3 = mksource([], body=["cfg = JSON.parse(File.read(File.join(__dir__, '..', 'config.json')))",
                            "c = OpenSSL::Cipher.new(cfg['cipher']); c.encrypt; c.key = \"\\0\" * 32; c.iv = \"\\0\" * 12",
                            "OpenSSL::PKey::RSA.new(cfg['rsa_bits']).encrypt('m', 'rsa_padding_mode' => 'oaep', 'rsa_oaep_md' => cfg['oaep_md'])",
                            "OpenSSL::PKey::EC.generate(cfg['curve']).sign(cfg['sign'], 'm')",
                            "cfg['hashes'].each { |h| OpenSSL::Digest.new(h).digest('m') }", "OpenSSL::PKey.generate_key(cfg['kem'])"], extra_requires=["openssl"])
    t3 = t3.replace("require 'openssl'", "require 'json'\nrequire 'openssl'")
    t4 = mksource([], body=["ossl = Object.const_get(['Open', 'SSL'].join)", "ossl.const_get(:Cipher).public_send(:new, 'aes-256-gcm').tap { |c| c.encrypt; c.key = \"\\0\" * 32; c.iv = \"\\0\" * 12 }",
                            "ossl.const_get(:PKey).const_get(:RSA).public_send(:new, 2048).public_send(:encrypt, 'm', 'rsa_padding_mode' => 'oaep', 'rsa_oaep_md' => 'sha256')",
                            "ossl.const_get(:PKey).const_get(:EC).public_send(:generate, 'prime256v1').public_send(:sign, 'SHA256', 'm')",
                            "ossl.const_get(:Digest).public_send(:new, 'SHA256').digest('m')", "ossl.const_get(:Digest).public_send(:new, 'MD5').digest('m')",
                            "ossl.const_get(:PKey).public_send(:generate_key, 'ML-KEM-768')"], extra_requires=["openssl"])
    t5 = mksource([], body=["d = ->(s) { s.unpack1('m') }", f"c = OpenSSL::Cipher.new(d.('{b64('aes-256-gcm')}')); c.encrypt; c.key = \"\\0\" * 32; c.iv = \"\\0\" * 12",
                            f"OpenSSL::PKey::RSA.new(2048).encrypt('m', 'rsa_padding_mode' => 'oaep', 'rsa_oaep_md' => d.('{b64('sha256')}'))",
                            f"OpenSSL::PKey::EC.generate(d.('{b64('prime256v1')}')).sign(d.('{b64('SHA256')}'), 'm')",
                            f"OpenSSL::Digest.new(d.('{b64('SHA256')}')).digest('m')", f"OpenSSL::Digest.new(d.('{b64('MD5')}')).digest('m')",
                            f"OpenSSL::PKey.generate_key(d.('{b64('ML-KEM-768')}'))"], extra_requires=["openssl"])
    for t, src in (("t2", t2), ("t4", t4), ("t5", t5)):
        (H / t / "app.rb").write_text(src, encoding="utf-8", newline="\n")
    gem_dir(H / "t3", t3, config=cfg)
    gem_dir(H / "t8", t1)
    print("Ruby hiding variants: run, obfuscate, gem ...", flush=True)
    docker(W, IMG, "set -e; for t in t1 t2 t4 t5; do ruby hid/$t/app.rb | grep -q ok; done; ruby hid/t3/bin/cbapp | grep -q ok; "
                   "ruby obf.rb hid/t1/app.rb hid/t6/app.rb && ruby hid/t6/app.rb | grep -q ok")
    gem_dir(H / "t12", (H / "t6" / "app.rb").read_text(encoding="utf-8"))
    build_gem("hid/t3", "hid/t3_config.gem")
    build_gem("hid/t8", "hid/t8_app.gem")
    build_gem("hid/t12", "hid/t12_obfuscated.gem")

    def emit(rel, path, table, src, fname, tags, how):
        em.emit(f"ruby/hiding/{rel}", path, type="ruby", group="rb/hiding_ref", categories=CAT, findings=findings_from(table, src, fname, "ruby-api"), libraries=[],
                licences=["generated"], recipe=f"generators/ruby/gen_ruby.py (hiding reference app; Ruby {ruby_v})", tags=tags,
                derivation=f"Reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) {how}; the same calls are expected.")

    same = [(a, p, "same calls as ruby/hiding/t1_plain.rb (transformed)") for a, p, _ in REF_TABLE]
    emit("t1_plain.rb", H / "t1" / "app.rb", REF_TABLE, t1, "app.rb", ["source-script"], "in plain view")
    emit("t2_wrappers.rb", H / "t2" / "app.rb", [("AES-256-GCM", {}, "make_cipher('aes-256-gcm'"), ("RSA", RSA_OAEP, "make_key(:rsa, 2048)"), ("ECDSA", {"curve": "secp256r1"}, "make_key(:ec, 'prime256v1')"),
                                                 ("SHA-256", {}, "digest_of('SHA256')"), ("MD5", {}, "digest_of('MD5')"), ("ML-KEM-768", {}, "def kem_name = 'ML-KEM-768'")],
         t2, "app.rb", ["wrapper"], "with every call going through the program's own wrapper methods")
    emit("t3_config.gem", H / "t3_config.gem", [("AES-256-GCM", {}, "config.json: cipher=aes-256-gcm"), ("RSA", RSA_OAEP, "config.json: rsa_bits=2048, oaep_md=sha256"),
                                                ("ECDSA", {"curve": "secp256r1"}, "config.json: curve=prime256v1, sign=SHA256"), ("SHA-256", {}, "config.json: hashes=[SHA256]"),
                                                ("MD5", {}, "config.json: hashes=[MD5]"), ("ML-KEM-768", {}, "config.json: kem=ML-KEM-768")],
         "", "lib/cbapp.rb", ["runtime-config", "gem"], "reading algorithm names and sizes from config.json at run time (both in one .gem)")
    emit("t4_const_get.rb", H / "t4" / "app.rb", [("AES-256-GCM", {}, "'aes-256-gcm'"), ("RSA", RSA_OAEP, "public_send(:new, 2048)"), ("ECDSA", {"curve": "secp256r1"}, "'prime256v1'"),
                                                  ("SHA-256", {}, "public_send(:new, 'SHA256')"), ("MD5", {}, "public_send(:new, 'MD5')"), ("ML-KEM-768", {}, "'ML-KEM-768'")],
         t4, "app.rb", ["dynamic-load"], "reaching OpenSSL through const_get of a computed name and calling every method with public_send")
    emit("t5_base64_names.rb", H / "t5" / "app.rb", [("AES-256-GCM", {}, b64("aes-256-gcm")), ("RSA", RSA_OAEP, "OpenSSL::PKey::RSA.new(2048)"), ("ECDSA", {"curve": "secp256r1"}, b64("prime256v1")),
                                                     ("SHA-256", {}, f"OpenSSL::Digest.new(d.('{b64('SHA256')}'))"), ("MD5", {}, b64("MD5")), ("ML-KEM-768", {}, b64("ML-KEM-768"))],
         t5, "app.rb", ["encoded-strings"], "with every algorithm name base64-encoded")
    emit("t6_obfuscated.rb", H / "t6" / "app.rb", same, "", "app.rb", ["obfuscated"], "after Ripper-based obfuscation (all single-quoted strings as \\x escapes, comments removed)")
    emit("t8_app.gem", H / "t8_app.gem", same, "", "lib/cbapp.rb", ["gem"], "packaged as a .gem")
    emit("t12_obfuscated.gem", H / "t12_obfuscated.gem", same, "", "lib/cbapp.rb", ["obfuscated", "gem"], "obfuscated and packaged as a .gem")


def negatives(em):
    N = W / "neg"
    N.mkdir()
    files = {
        "hello_world.rb": ("puts 'hello, world'\n", ["AES", "SHA-256"], ["no-crypto"]),
        "strings_only.rb": ("# This tool does NOT use AES-256-GCM, RSA-2048, MD5 or SHA-256; the API server does.\n"
                            "HELP = 'usage: tool [--cipher aes-256-gcm] [--hash sha256] (ignored)'\n"
                            "NOTE = 'server keys are RSA-2048, certificates are ECDSA P-256'\n"
                            "puts HELP.size + NOTE.size\n", ["AES", "RSA", "MD5", "SHA-256", "ECDSA"], ["documentation-strings", "decoy"]),
        "lookalikes.rb": ("# non-cryptographic look-alikes: Zlib.crc32, base64, XOR checksum, rand\n"
                          "require 'zlib'\n"
                          "xorsum = 'm'.bytes.reduce(0) { |x, b| x ^ b }\n"
                          "puts Zlib.crc32('m'), ['m'].pack('m0'), xorsum, rand(1_000_000)\n", ["CRC32", "AES", "RC4", "SHA-256"], ["crc-table", "decoy", "weak-prng"]),
    }
    for fname, (src, decoys, tags) in files.items():
        (N / fname).write_text(src, encoding="utf-8", newline="\n")
        em.emit(f"negatives/ruby/{fname}", N / fname, type="negative", group=f"neg/rb_{fname.split('.')[0]}", categories=CAT, findings=[], negative=True,
                derivation="Hand-written Ruby with no cryptography" + (" (algorithm names only in comments and strings)" if "documentation-strings" in tags else "") + ".",
                recipe="generators/ruby/gen_ruby.py", must_not_report=decoys, tags=tags + ["ruby"], licences=["generated"])


if __name__ == "__main__":
    main()
