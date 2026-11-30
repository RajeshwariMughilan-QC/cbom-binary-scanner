#!/usr/bin/env python3
"""Layer 5 additions (GAPS.md step 12). Runs in WSL.

- post-quantum key files written by OpenSSL 3.5.0 genpkey: ML-KEM-768 (PEM private, PEM public), ML-KEM-1024 (DER),
  ML-DSA-65 (PEM), SLH-DSA-SHA2-128s (PEM)
- hybrid post-quantum TLS group settings: nginx `ssl_ecdh_curve` and an openssl.cnf `Groups` line with X25519MLKEM768
- OpenSSH certificates (ssh-keygen -s): Ed25519 user key certified by an RSA-3072 CA (rsa-sha2-512), RSA-2048 user key
  certified by an ECDSA P-256 CA
- JWK / JWKS files written with jwcrypto 1.5.6 (venv /root/bpylibs): RSA-2048 RS256, EC P-256 ES256, OKP Ed25519 EdDSA,
  oct HS256, and a JWKS with an RS256 RSA key and an ES384 P-384 key

Every expectation comes from the generating command's own parameters (DECISIONS D1).
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F  # noqa: E402

W = Path(os.environ.get("BKEYXGEN", "/root/bkeysx"))
OSSL_DIR = "/root/blibs/openssl-3.5.0/x86_64-gcc-O2"
OSSL = f"LD_LIBRARY_PATH={OSSL_DIR}/lib {OSSL_DIR}/bin/openssl"
PY = "/root/bpylibs/bin/python"


def sh(cmd):
    r = subprocess.run(["bash", "-c", cmd], cwd=W, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"failed: {cmd}\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
    return r.stdout


def main():
    shutil.rmtree(W, ignore_errors=True)
    W.mkdir(parents=True)
    em = Emitter("keys_extra")
    ov = sh(f"{OSSL} version").strip()

    def key(iid, fname, findings, derivation, recipe, tags, cat="certs", typ="key"):
        em.emit(iid, W / fname, type=typ, group=f"keysx/{Path(fname).stem.split('.')[0]}", categories=[cat], findings=findings, derivation=derivation, recipe=recipe,
                tags=tags, licences=["generated"], reproducible=False, repro_note="random key material; the expectation does not depend on it")

    # ---- post-quantum key files
    for fname, alg, cmd in [("mlkem768.key.pem", "ML-KEM-768", "genpkey -algorithm ML-KEM-768 -out mlkem768.key.pem"),
                            ("mlkem1024.key.der", "ML-KEM-1024", "genpkey -algorithm ML-KEM-1024 -outform DER -out mlkem1024.key.der"),
                            ("mldsa65.key.pem", "ML-DSA-65", "genpkey -algorithm ML-DSA-65 -out mldsa65.key.pem"),
                            ("slhdsa_sha2_128s.key.pem", "SLH-DSA-SHA2-128s", "genpkey -algorithm SLH-DSA-SHA2-128s -out slhdsa_sha2_128s.key.pem")]:
        sh(f"{OSSL} {cmd}")
        fmt = "der" if fname.endswith(".der") else "pem"
        key(f"keys/pqc/{fname}", fname, [F(alg, "present", f"openssl {cmd}", "certs")], f"{alg} private key written by `openssl {cmd}` ({ov}).",
            f"generators/certs/gen_keys_extra.py ({ov})", [fmt, "private", "pqc", "unencrypted"])
    sh(f"{OSSL} pkey -in mlkem768.key.pem -pubout -out mlkem768.pub.pem")
    key("keys/pqc/mlkem768.pub.pem", "mlkem768.pub.pem", [F("ML-KEM-768", "present", "openssl pkey -in mlkem768.key.pem -pubout", "certs")],
        "ML-KEM-768 public key exported by `openssl pkey -pubout`.", f"generators/certs/gen_keys_extra.py ({ov})", ["pem", "public", "pqc"])

    # ---- hybrid post-quantum TLS groups
    (W / "nginx_hybrid.conf").write_text("server {\n    listen 443 ssl;\n    ssl_certificate /etc/ssl/certs/server.pem;\n    ssl_certificate_key /etc/ssl/private/server.key;\n"
                                         "    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\n}\n")
    em.emit("configs/nginx/hybrid_pq_groups.conf", W / "nginx_hybrid.conf", type="config", group="cfgx/nginx_hybrid", categories=["config-tls"],
            findings=[F("TLS-1.3", "config_enabled", "ssl_protocols TLSv1.3", "config-tls"), F("X25519MLKEM768", "config_enabled", "ssl_ecdh_curve X25519MLKEM768:...", "config-tls"),
                      F("X25519", "config_enabled", "ssl_ecdh_curve ...:X25519:...", "config-tls"), F("secp384r1", "config_enabled", "ssl_ecdh_curve ...:secp384r1", "config-tls")],
            derivation="nginx server block written by the generator; the expected groups are the ssl_ecdh_curve list, the protocol the ssl_protocols line.",
            recipe="generators/certs/gen_keys_extra.py", tags=["nginx", "strong", "pqc"], licences=["generated"])
    (W / "openssl_hybrid.cnf").write_text("openssl_conf = default_conf\n\n[default_conf]\nssl_conf = ssl_sect\n\n[ssl_sect]\nsystem_default = system_default_sect\n\n"
                                          "[system_default_sect]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:SecP256r1MLKEM768:X25519\n")
    em.emit("configs/openssl/hybrid_pq_groups.cnf", W / "openssl_hybrid.cnf", type="config", group="cfgx/openssl_hybrid", categories=["config-tls"],
            findings=[F("TLS-1.3", "config_enabled", "MinProtocol = TLSv1.3", "config-tls"), F("X25519MLKEM768", "config_enabled", "Groups = X25519MLKEM768:...", "config-tls"),
                      F("SecP256r1MLKEM768", "config_enabled", "Groups = ...:SecP256r1MLKEM768:...", "config-tls"), F("X25519", "config_enabled", "Groups = ...:X25519", "config-tls")],
            derivation="OpenSSL configuration written by the generator; expectations are the MinProtocol and Groups lines.",
            recipe="generators/certs/gen_keys_extra.py", tags=["openssl", "strong", "pqc"], licences=["generated"])

    # ---- OpenSSH certificates
    sh("ssh-keygen -q -t rsa -b 3072 -N '' -f ca_rsa -C ca && ssh-keygen -q -t ed25519 -N '' -f user_ed -C user && "
       "ssh-keygen -q -s ca_rsa -I bench -n bench -V +52w user_ed.pub")
    key("keys/ssh/user_ed25519-cert.pub", "user_ed-cert.pub",
        [F("Ed25519", "present", "certified key: ssh-keygen -t ed25519", "ssh-keys"), F("RSA", "present", "CA key inside the certificate: ssh-keygen -t rsa -b 3072", "ssh-keys", key_bits=3072),
         F("SHA-512", "present", "CA signature rsa-sha2-512 (ssh-keygen default for RSA CA keys)", "ssh-keys")],
        "OpenSSH user certificate (ssh-keygen -s): an Ed25519 key signed by an RSA-3072 CA with rsa-sha2-512.", "generators/certs/gen_keys_extra.py (ssh-keygen)",
        ["openssh-certificate", "public"], cat="ssh-keys")
    sh("ssh-keygen -q -t ecdsa -b 256 -N '' -f ca_ec -C ca && ssh-keygen -q -t rsa -b 2048 -N '' -f user_rsa -C user && ssh-keygen -q -s ca_ec -I bench2 -n bench -V +52w user_rsa.pub")
    key("keys/ssh/user_rsa2048-cert.pub", "user_rsa-cert.pub",
        [F("RSA", "present", "certified key: ssh-keygen -t rsa -b 2048", "ssh-keys", key_bits=2048), F("ECDSA", "present", "CA key: ssh-keygen -t ecdsa -b 256 (ecdsa-sha2-nistp256)", "ssh-keys", curve="secp256r1"),
         F("SHA-256", "present", "ecdsa-sha2-nistp256 signature hash", "ssh-keys")],
        "OpenSSH user certificate: an RSA-2048 key signed by an ECDSA P-256 CA.", "generators/certs/gen_keys_extra.py (ssh-keygen)", ["openssh-certificate", "public"], cat="ssh-keys")

    # ---- JWK / JWKS (jwcrypto)
    jw = (W / "jwk.py")
    jw.write_text("import json\nfrom jwcrypto import jwk\n"
                  "w = lambda f, k, priv=True: open(f, 'w').write(k.export(private_key=priv) + '\\n')\n"
                  "w('jwk_rsa2048_rs256.json', jwk.JWK.generate(kty='RSA', size=2048, alg='RS256', use='sig'))\n"
                  "w('jwk_ec_p256_es256.json', jwk.JWK.generate(kty='EC', crv='P-256', alg='ES256', use='sig'))\n"
                  "w('jwk_ed25519_eddsa.json', jwk.JWK.generate(kty='OKP', crv='Ed25519', alg='EdDSA', use='sig'))\n"
                  "w('jwk_oct_hs256.json', jwk.JWK.generate(kty='oct', size=256, alg='HS256', use='sig'))\n"
                  "ks = jwk.JWKSet(); ks.add(jwk.JWK.generate(kty='RSA', size=2048, alg='RS256', kid='r1')); ks.add(jwk.JWK.generate(kty='EC', crv='P-384', alg='ES384', kid='e1'))\n"
                  "open('jwks_public.json', 'w').write(ks.export(private_keys=False) + '\\n')\n")
    sh(f"{PY} jwk.py")
    rec = "generators/certs/gen_keys_extra.py (jwcrypto 1.5.6)"
    for fname, fs in [("jwk_rsa2048_rs256.json", [F("RSA", "present", "kty=RSA size=2048 alg=RS256", "certs", key_bits=2048, padding="PKCS1"), F("SHA-256", "present", "alg=RS256", "certs")]),
                      ("jwk_ec_p256_es256.json", [F("ECDSA", "present", "kty=EC crv=P-256 alg=ES256", "certs", curve="secp256r1"), F("SHA-256", "present", "alg=ES256", "certs")]),
                      ("jwk_ed25519_eddsa.json", [F("Ed25519", "present", "kty=OKP crv=Ed25519 alg=EdDSA", "certs")]),
                      ("jwk_oct_hs256.json", [F("HMAC", "present", "kty=oct alg=HS256", "certs", hash="SHA-256"), F("SHA-256", "present", "alg=HS256", "certs")]),
                      ("jwks_public.json", [F("RSA", "present", "kid=r1 kty=RSA size=2048 alg=RS256", "certs", key_bits=2048, padding="PKCS1"), F("SHA-256", "present", "alg=RS256", "certs"),
                                            F("ECDSA", "present", "kid=e1 kty=EC crv=P-384 alg=ES384", "certs", curve="secp384r1"), F("SHA-384", "present", "alg=ES384", "certs")])]:
        key(f"keys/jwk/{fname}", fname, fs, f"JSON Web Key{' Set' if 'jwks' in fname else ''} written by jwcrypto with the parameters in the evidence.", rec, ["jwk", "json"])
    em.flush()
    print("emitted", len(em.ids), "extra key/config inputs")


if __name__ == "__main__":
    main()
