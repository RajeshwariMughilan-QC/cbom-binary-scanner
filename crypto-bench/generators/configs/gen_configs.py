#!/usr/bin/env python3
"""Configuration files (spec 5.10): weak and strong variants for nginx, Apache httpd, HAProxy, lighttpd, Caddy, Envoy, Traefik,
OpenSSH (sshd/ssh with Match/Host scope), openssl.cnf, java.security, Spring Boot, Android network security config, Schannel .reg,
Postfix, Dovecot, OpenVPN, WireGuard, strongSwan; plus include-directive trees as tar archives.

Each variant is described by a small data structure; the text AND the ground truth are rendered from it, so the expectation is derived
from what the config says plus the documented default of the named server version (cited in `evidence`), never from a tool.
"""
import io
import itertools
import json
import os
import re
import sys
import tarfile
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F  # noqa: E402
import yaml  # noqa: E402

WEAK = {w["id"]: w["source"] for w in yaml.safe_load((HERE.parent.parent / "vocabulary" / "weaknesses.yaml").read_text())["weaknesses"]}
em = Emitter("configs")
OUT = Path(os.environ.get("BCFG", "/root/bcfg"))
OUT.mkdir(parents=True, exist_ok=True)


def weak(*ids):
    return [{"id": i, "source": WEAK[i]} for i in dict.fromkeys(ids)]


# ------------------------------------------------------------------------------------------------------ cipher-suite parsing
KEX = {"ECDHE": "ECDH", "DHE": "DH", "ECDH": "ECDH", "DH": "DH", "kRSA": "RSA"}


def suite(name):
    """findings (algorithm, params) implied by an OpenSSL/IANA style suite name (RFC 8446/5246 naming)"""
    n = name.upper().replace("TLS_", "").replace("_", "-")
    out = []
    parts = n.split("-")
    if parts[0] in ("ECDHE", "DHE", "ECDH", "DH"):
        out.append((KEX[parts[0]], {}))
        if parts[1] in ("RSA", "ECDSA"):
            out.append((parts[1], {}))
    elif parts[0] == "RSA":
        out.append(("RSA", {}))
    s = "-".join(parts)
    pairs = [("AES256-GCM", "AES-256-GCM"), ("AES128-GCM", "AES-128-GCM"), ("AES-256-GCM", "AES-256-GCM"), ("AES-128-GCM", "AES-128-GCM"), ("CHACHA20-POLY1305", "ChaCha20-Poly1305"),
             ("AES256-CCM", "AES-256-CCM"), ("AES128-CCM", "AES-128-CCM"), ("AES256-SHA256", "AES-256-CBC"), ("AES128-SHA256", "AES-128-CBC"), ("AES256-SHA384", "AES-256-CBC"),
             ("AES-256-CBC", "AES-256-CBC"), ("AES-128-CBC", "AES-128-CBC"), ("AES256-SHA", "AES-256-CBC"), ("AES128-SHA", "AES-128-CBC"), ("CAMELLIA256", "Camellia-256-CBC"),
             ("CAMELLIA128", "Camellia-128-CBC"), ("DES-CBC3", "3DES-CBC"), ("3DES-EDE-CBC", "3DES-CBC"), ("RC4", "RC4"), ("DES-CBC", "DES-CBC"), ("SEED", "SEED-CBC"), ("IDEA", "IDEA-CBC")]
    for key, alg in pairs:
        if key in s:
            out.append((alg, {}))
            break
    for key, alg in (("SHA384", "SHA-384"), ("SHA256", "SHA-256"), ("SHA512", "SHA-512")):
        if s.endswith(key) or ("GCM-" + key) in s or ("POLY1305-" + key) in s:
            out.append((alg, {}))
            break
    else:
        if s.endswith("-SHA") or "-SHA-" in s:
            out.append(("SHA-1", {}))
        elif s.endswith("MD5"):
            out.append(("MD5", {}))
    return out


def suite_weak(name):
    n = name.upper()
    w = []
    if "RC4" in n:
        w.append("weak-cipher-rc4")
    if "3DES" in n or "DES-CBC3" in n or "DES-EDE3" in n:
        w.append("weak-cipher-3des")
    if re.search(r"(^|-)DES-CBC(-|$)", n) and "3" not in n:
        w.append("weak-cipher-des")
    if "NULL" in n:
        w.append("weak-cipher-null")
    if "EXP" in n or "EXPORT" in n:
        w.append("weak-cipher-export")
    if n.endswith("-SHA") and "CBC" not in n and "GCM" not in n and "POLY" not in n and "RC4" not in n:
        w.append("weak-cipher-cbc-sha1")
    return w


PROTO = {"TLSv1": "TLS-1.0", "TLSv1.0": "TLS-1.0", "TLSv1.1": "TLS-1.1", "TLSv1.2": "TLS-1.2", "TLSv1.3": "TLS-1.3", "SSLv3": "SSLv3", "SSLv2": "SSLv2"}
PW = {"SSLv3": "sslv3-enabled", "TLSv1": "tls-1.0-enabled", "TLSv1.0": "tls-1.0-enabled", "TLSv1.1": "tls-1.1-enabled"}


def build(enabled_protocols=(), disabled_protocols=(), ciphers_enabled=(), ciphers_disabled=(), extra=(), where="", cite="", category="config-tls", extra_weak=()):
    """(findings, protocols, weaknesses) from a structural description"""
    f, protos, ws = [], [], list(extra_weak)
    for p in enabled_protocols:
        f.append(F(PROTO[p], "config_enabled", f"{where}: enables {p}. {cite}".strip(), category))
        protos.append({"name": "TLS" if p.startswith("TLS") else "SSL", "version": PROTO[p].split("-")[-1] if PROTO[p].startswith("TLS") else "3.0", "status": "enabled"})
        if p in PW:
            ws.append(PW[p])
    for p in disabled_protocols:
        f.append(F(PROTO[p], "config_disabled", f"{where}: disables {p}. {cite}".strip(), category))
        protos.append({"name": "TLS" if p.startswith("TLS") else "SSL", "version": PROTO[p].split("-")[-1] if PROTO[p].startswith("TLS") else "3.0", "status": "disabled"})
    seen = set()
    for c in ciphers_enabled:
        for alg, params in suite(c):
            if (alg, "e") in seen:
                continue
            seen.add((alg, "e"))
            f.append(F(alg, "config_enabled", f"{where}: cipher list names {c}. {cite}".strip(), category, **params))
        ws += suite_weak(c)
    for c in ciphers_disabled:
        for alg, params in suite(c):
            if (alg, "e") in seen or (alg, "d") in seen:
                continue
            seen.add((alg, "d"))
            f.append(F(alg, "config_disabled", f"{where}: cipher list excludes {c}. {cite}".strip(), category, **params))
    for item in extra:
        f.append(item)
    return f, protos, weak(*ws)


def put(iid, text, group, cats, findings, protocols, weaknesses, why, tags=(), recipe="generators/configs/gen_configs.py", typ="config", fname=None):
    tags = list(tags)
    if iid.startswith("configs/nginx/"):
        tags.append("nginx-live")
    if iid.startswith("configs/ssh/sshd_config"):
        tags.append("sshd")
    p = OUT / iid.replace("/", "__")
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8", newline="\n")
    em.emit(iid, p, type=typ, group=group, categories=cats, findings=findings, protocols=protocols, weaknesses=weaknesses, tags=list(tags),
            derivation=f"Rendered by generators/configs/gen_configs.py from a structural description ({why}); expectations are the settings the text states plus the documented defaults cited in each evidence field.",
            recipe=recipe, licences=["generated (no third-party content)"], reproducible=True)


STRONG_SUITES = ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256"]
WEAK_SUITES = ["DES-CBC3-SHA", "RC4-SHA", "RC4-MD5", "AES128-SHA", "AES256-SHA", "DHE-RSA-AES128-SHA"]
MIXED_SUITES = ["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA", "DES-CBC3-SHA"]

# =================================================================================================================== nginx
NGINX = "nginx 1.24 (ssl_protocols default `TLSv1.2 TLSv1.3` since 1.23.4; ssl_ciphers default `HIGH:!aNULL:!MD5`; nginx docs)"
nginx_variants = {
    "strong_tls12_13": (["TLSv1.2", "TLSv1.3"], STRONG_SUITES, []),
    "strong_tls13_only": (["TLSv1.3"], [], []),
    "weak_tls10_11_12": (["TLSv1", "TLSv1.1", "TLSv1.2"], MIXED_SUITES, []),
    "weak_sslv3": (["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"], WEAK_SUITES, []),
    "weak_rc4_3des": (["TLSv1.2"], ["RC4-SHA", "DES-CBC3-SHA", "ECDHE-RSA-AES128-GCM-SHA256"], []),
    "mixed_cbc_sha1": (["TLSv1.2"], ["ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES256-SHA", "AES128-SHA"], []),
    "explicit_disable_legacy": (["TLSv1.2", "TLSv1.3"], STRONG_SUITES[:2], ["!RC4", "!3DES"]),
}
for name, (protos, suites, negs) in nginx_variants.items():
    cipher_line = f"    ssl_ciphers {':'.join(suites + negs)};\n" if suites else ""
    text = textwrap.dedent(f"""\
        # nginx TLS server block ({name})
        events {{ worker_connections 64; }}
        http {{
          server {{
            listen 8443 ssl;
            server_name bench.example;
            ssl_certificate     /etc/ssl/bench/server.crt;
            ssl_certificate_key /etc/ssl/bench/server.key;
            ssl_protocols {' '.join(protos)};
        """) + cipher_line + textwrap.dedent("""\
            ssl_prefer_server_ciphers on;
            location / { return 200 "ok"; }
          }
        }
        """)
    f, pr, ws = build(protos, [], [s for s in suites], [], where="ssl_protocols/ssl_ciphers", cite=NGINX)
    if not suites:
        f += [F("TLS-1.3", "config_enabled", "ssl_protocols TLSv1.3 only; TLS 1.3 suites are fixed by OpenSSL (nginx docs: ssl_ciphers does not affect TLS 1.3)", "config-tls")] if False else []
    put(f"configs/nginx/{name}.conf", text, f"cfg/nginx/{name}", ["config-tls"], f, pr, ws, "nginx ssl_protocols + ssl_ciphers", ["weak" if ws else "strong"])
# default-protocol variant: no ssl_protocols line, relies on documented default
text = "events { worker_connections 64; }\nhttp {\n  server {\n    listen 8443 ssl;\n    ssl_certificate /etc/ssl/bench/server.crt;\n    ssl_certificate_key /etc/ssl/bench/server.key;\n    location / { return 200 'ok'; }\n  }\n}\n"
f, pr, ws = build(["TLSv1.2", "TLSv1.3"], [], [], [], where="no ssl_protocols directive (documented default)", cite=NGINX)
put("configs/nginx/default_protocols.conf", text, "cfg/nginx/default_protocols", ["config-tls"], f, pr, ws, "nginx relying on the documented default ssl_protocols", ["default"])
# DH parameters and curves
text = "events { worker_connections 64; }\nhttp {\n  server {\n    listen 8443 ssl;\n    ssl_certificate /etc/ssl/bench/server.crt;\n    ssl_certificate_key /etc/ssl/bench/server.key;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers DHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;\n    ssl_dhparam /etc/ssl/bench/dhparam2048.pem;\n    ssl_ecdh_curve secp384r1:prime256v1;\n  }\n}\n"
f, pr, ws = build(["TLSv1.2", "TLSv1.3"], [], ["DHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384"], [], where="ssl_ciphers", cite=NGINX)
f += [F("secp384r1", "config_enabled", "ssl_ecdh_curve secp384r1:prime256v1", "config-tls"), F("secp256r1", "config_enabled", "ssl_ecdh_curve secp384r1:prime256v1 (prime256v1 = secp256r1)", "config-tls")]
put("configs/nginx/dhparam_curves.conf", text, "cfg/nginx/dhparam_curves", ["config-tls"], f, pr, ws, "nginx DHE + ecdh_curve", ["strong"])

# include-directive tree (tar): main file includes a shared TLS snippet
for name, (protos, suites, negs) in {"include_weak": (["TLSv1", "TLSv1.1", "TLSv1.2"], MIXED_SUITES, []), "include_strong": (["TLSv1.2", "TLSv1.3"], STRONG_SUITES[:3], [])}.items():
    snippet = f"ssl_protocols {' '.join(protos)};\nssl_ciphers {':'.join(suites)};\nssl_prefer_server_ciphers on;\n"
    main = "events { worker_connections 64; }\nhttp {\n  server {\n    listen 8443 ssl;\n    ssl_certificate /etc/ssl/bench/server.crt;\n    ssl_certificate_key /etc/ssl/bench/server.key;\n    include snippets/tls.conf;\n  }\n}\n"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for fn, content in (("nginx.conf", main), ("snippets/tls.conf", snippet)):
            ti = tarfile.TarInfo(fn)
            data = content.encode()
            ti.size, ti.mtime, ti.mode = len(data), 1700000000, 0o644
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            t.addfile(ti, io.BytesIO(data))
    f, pr, ws = build(protos, [], suites, [], where="snippets/tls.conf (pulled in by `include snippets/tls.conf;` in nginx.conf)", cite=NGINX)
    put(f"configs/nginx/{name}.tar", buf.getvalue(), f"cfg/nginx/{name}", ["config-tls", "containers"], f, pr, ws, "nginx with an include directive", ["include", "weak" if ws else "strong"], typ="config")

# =================================================================================================================== Apache httpd
APACHE = "Apache httpd 2.4 mod_ssl (SSLProtocol default `all`; SSLCipherSuite default per OpenSSL `DEFAULT`; Apache docs)"
apache_variants = {
    "strong": ("all -SSLv3 -TLSv1 -TLSv1.1", ["TLSv1.2", "TLSv1.3"], ["SSLv3", "TLSv1", "TLSv1.1"], STRONG_SUITES),
    "weak_tls10": ("all -SSLv3", ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], ["SSLv3"], MIXED_SUITES),
    "weak_sslv3": ("+SSLv3 +TLSv1 +TLSv1.1 +TLSv1.2", ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"], [], WEAK_SUITES),
    "tls13_only": ("-all +TLSv1.3", ["TLSv1.3"], ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"], []),
    "tls12_only": ("-all +TLSv1.2", ["TLSv1.2"], ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.3"], STRONG_SUITES[:2]),
}
for name, (line, en, dis, suites) in apache_variants.items():
    text = ("<VirtualHost *:8443>\n  SSLEngine on\n  SSLCertificateFile /etc/ssl/bench/server.crt\n  SSLCertificateKeyFile /etc/ssl/bench/server.key\n"
            f"  SSLProtocol {line}\n" + (f"  SSLCipherSuite {':'.join(suites)}\n" if suites else "") + "  SSLHonorCipherOrder on\n</VirtualHost>\n")
    f, pr, ws = build(en, dis, suites, [], where="SSLProtocol/SSLCipherSuite", cite=APACHE)
    put(f"configs/apache/{name}.conf", text, f"cfg/apache/{name}", ["config-tls"], f, pr, ws, "Apache mod_ssl SSLProtocol", ["weak" if ws else "strong"])
text = "<VirtualHost *:8443>\n  SSLEngine on\n  SSLCertificateFile /etc/ssl/bench/server.crt\n  SSLCertificateKeyFile /etc/ssl/bench/server.key\n  SSLOpenSSLConfCmd Curves X25519:secp384r1\n  SSLOpenSSLConfCmd DHParameters /etc/ssl/bench/ffdhe2048.pem\n</VirtualHost>\n"
f, pr, ws = build([], [], [], [], where="SSLOpenSSLConfCmd", cite=APACHE, extra=[F("X25519", "config_enabled", "SSLOpenSSLConfCmd Curves X25519:secp384r1", "config-tls"), F("secp384r1", "config_enabled", "SSLOpenSSLConfCmd Curves X25519:secp384r1", "config-tls"),
                                                                       F("DH-ffdhe2048", "config_enabled", "SSLOpenSSLConfCmd DHParameters names ffdhe2048.pem (RFC 7919 group, file name states it)", "config-tls")])
put("configs/apache/curves_dh.conf", text, "cfg/apache/curves_dh", ["config-tls"], f, pr, ws, "Apache curves and DH params", ["strong"])

# =================================================================================================================== HAProxy
HAP = "HAProxy 2.8 (ssl-min-ver default TLSv1.2 since 2.2; HAProxy configuration manual)"
for name, (opts, en, dis, suites13, suites12) in {
    "strong": ("ssl-min-ver TLSv1.2", ["TLSv1.2", "TLSv1.3"], ["SSLv3", "TLSv1", "TLSv1.1"], ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"], STRONG_SUITES[:3]),
    "weak": ("ssl-min-ver SSLv3", ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], [], ["TLS_AES_128_GCM_SHA256"], MIXED_SUITES),
    "no_old_flags": ("no-sslv3 no-tlsv10 no-tlsv11", ["TLSv1.2", "TLSv1.3"], ["SSLv3", "TLSv1", "TLSv1.1"], ["TLS_AES_256_GCM_SHA384"], STRONG_SUITES[:2]),
    "weak_tls10": ("ssl-min-ver TLSv1.0", ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], ["SSLv3"], ["TLS_AES_128_GCM_SHA256"], ["AES128-SHA", "ECDHE-RSA-AES128-SHA"]),
}.items():
    text = (f"global\n  ssl-default-bind-options {opts}\n  ssl-default-bind-ciphers {':'.join(suites12)}\n  ssl-default-bind-ciphersuites {':'.join(suites13)}\n"
            "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend fe\n  bind :8443 ssl crt /etc/ssl/bench/server.pem\n  default_backend be\nbackend be\n  server s1 127.0.0.1:8080\n")
    f, pr, ws = build(en, dis, suites12 + suites13, [], where="ssl-default-bind-options/ciphers", cite=HAP)
    put(f"configs/haproxy/{name}.cfg", text, f"cfg/haproxy/{name}", ["config-tls"], f, pr, ws, "HAProxy ssl-default-bind-*", ["weak" if ws else "strong"])

# =================================================================================================================== lighttpd / Caddy / Envoy / Traefik
LIGHT = "lighttpd 1.4 mod_openssl (ssl.openssl.ssl-conf-cmd MinProtocol; docs)"
for name, (minp, suites, en, dis) in {"strong": ("TLSv1.2", STRONG_SUITES[:3], ["TLSv1.2", "TLSv1.3"], ["TLSv1", "TLSv1.1"]), "weak": ("TLSv1", ["AES128-SHA", "DES-CBC3-SHA", "RC4-SHA"], ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], [])}.items():
    text = (f'server.modules += ( "mod_openssl" )\n$SERVER["socket"] == ":8443" {{\n  ssl.engine = "enable"\n  ssl.pemfile = "/etc/ssl/bench/server.pem"\n'
            f'  ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "{minp}", "CipherString" => "{":".join(suites)}")\n}}\n')
    f, pr, ws = build(en, dis, suites, [], where="ssl.openssl.ssl-conf-cmd", cite=LIGHT)
    put(f"configs/lighttpd/{name}.conf", text, f"cfg/lighttpd/{name}", ["config-tls"], f, pr, ws, "lighttpd MinProtocol/CipherString", ["weak" if ws else "strong"])
CADDY = "Caddy 2 (tls protocols default tls1.2 tls1.3; ciphers default per Go crypto/tls; Caddy docs)"
for name, (protos, ciphers, en) in {"strong": ("tls1.2 tls1.3", ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"], ["TLSv1.2", "TLSv1.3"]),
                                    "weak": ("tls1.0 tls1.2", ["TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"], ["TLSv1", "TLSv1.2"])}.items():
    text = f"bench.example {{\n  tls /etc/ssl/bench/server.crt /etc/ssl/bench/server.key {{\n    protocols {protos}\n    ciphers {' '.join(ciphers)}\n  }}\n  respond \"ok\"\n}}\n"
    f, pr, ws = build(en, [], ciphers, [], where="tls { protocols; ciphers }", cite=CADDY)
    put(f"configs/caddy/{name}.Caddyfile", text, f"cfg/caddy/{name}", ["config-tls"], f, pr, ws, "Caddy tls block", ["weak" if ws else "strong"])
ENVOY = "Envoy v1.30 TlsParameters (tls_minimum_protocol_version; envoy API docs)"
for name, (minv, maxv, suites, en) in {"strong": ("TLSv1_2", "TLSv1_3", ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"], ["TLSv1.2", "TLSv1.3"]),
                                       "weak": ("TLSv1_0", "TLSv1_2", ["AES128-SHA", "ECDHE-RSA-AES128-SHA"], ["TLSv1", "TLSv1.1", "TLSv1.2"])}.items():
    text = textwrap.dedent(f"""\
        static_resources:
          listeners:
          - name: l
            address: {{ socket_address: {{ address: 0.0.0.0, port_value: 8443 }} }}
            filter_chains:
            - transport_socket:
                name: envoy.transport_sockets.tls
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
                  common_tls_context:
                    tls_params:
                      tls_minimum_protocol_version: {minv}
                      tls_maximum_protocol_version: {maxv}
                      cipher_suites: [{', '.join(suites)}]
        """)
    f, pr, ws = build(en, [], suites, [], where="tls_params", cite=ENVOY)
    put(f"configs/envoy/{name}.yaml", text, f"cfg/envoy/{name}", ["config-tls"], f, pr, ws, "Envoy tls_params", ["weak" if ws else "strong"])
TRAEFIK = "Traefik v3 TLS options (minVersion default VersionTLS12; Traefik docs)"
for name, (minv, suites, en) in {"strong": ("VersionTLS12", ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"], ["TLSv1.2", "TLSv1.3"]),
                                 "weak": ("VersionTLS10", ["TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"], ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"])}.items():
    text = f"[tls.options.default]\n  minVersion = \"{minv}\"\n  cipherSuites = [{', '.join(chr(34) + s + chr(34) for s in suites)}]\n"
    f, pr, ws = build(en, [], suites, [], where="[tls.options.default]", cite=TRAEFIK)
    put(f"configs/traefik/{name}.toml", text, f"cfg/traefik/{name}", ["config-tls"], f, pr, ws, "Traefik tls.options", ["weak" if ws else "strong"])

# =================================================================================================================== OpenSSH (sshd_config / ssh_config with Match / Host)
SSH_NAMES = {  # OpenSSH algorithm name -> (benchmark algorithm, params, weakness)
    "chacha20-poly1305@openssh.com": ("ChaCha20-Poly1305", {}, None), "aes256-gcm@openssh.com": ("AES-256-GCM", {}, None), "aes128-gcm@openssh.com": ("AES-128-GCM", {}, None),
    "aes256-ctr": ("AES-256-CTR", {}, None), "aes192-ctr": ("AES-192-CTR", {}, None), "aes128-ctr": ("AES-128-CTR", {}, None),
    "aes256-cbc": ("AES-256-CBC", {}, "ssh-cbc-cipher"), "aes128-cbc": ("AES-128-CBC", {}, "ssh-cbc-cipher"), "3des-cbc": ("3DES-CBC", {}, "ssh-cbc-cipher"), "blowfish-cbc": ("Blowfish-CBC", {}, "ssh-cbc-cipher"),
    "arcfour": ("RC4", {}, "weak-cipher-rc4"), "arcfour256": ("RC4", {}, "weak-cipher-rc4"), "cast128-cbc": ("CAST5-CBC", {}, "ssh-cbc-cipher"),
    "hmac-sha2-512-etm@openssh.com": ("HMAC", {"hash": "SHA-512"}, None), "hmac-sha2-256-etm@openssh.com": ("HMAC", {"hash": "SHA-256"}, None), "hmac-sha2-512": ("HMAC", {"hash": "SHA-512"}, None),
    "hmac-sha2-256": ("HMAC", {"hash": "SHA-256"}, None), "hmac-sha1": ("HMAC", {"hash": "SHA-1"}, "weak-mac-sha1"), "hmac-md5": ("HMAC", {"hash": "MD5"}, "weak-mac-md5"),
    "umac-64@openssh.com": ("HMAC", {}, None),
    "curve25519-sha256": ("X25519", {}, None), "curve25519-sha256@libssh.org": ("X25519", {}, None), "ecdh-sha2-nistp256": ("ECDH", {"curve": "secp256r1"}, None),
    "ecdh-sha2-nistp384": ("ECDH", {"curve": "secp384r1"}, None), "diffie-hellman-group14-sha256": ("DH", {"group": "modp2048"}, None), "diffie-hellman-group16-sha512": ("DH", {"group": "modp4096"}, None),
    "diffie-hellman-group14-sha1": ("DH", {"group": "modp2048"}, "ssh-sha1-kex"), "diffie-hellman-group1-sha1": ("DH", {"group": "modp1024"}, "weak-kex-dh-lt-2048"),
    "diffie-hellman-group-exchange-sha1": ("DH", {}, "ssh-sha1-kex"), "sntrup761x25519-sha512@openssh.com": ("X25519", {}, None), "mlkem768x25519-sha256": ("X25519MLKEM768", {}, None),
    "ssh-ed25519": ("Ed25519", {}, None), "rsa-sha2-512": ("RSA", {}, None), "rsa-sha2-256": ("RSA", {}, None), "ecdsa-sha2-nistp256": ("ECDSA", {"curve": "secp256r1"}, None),
    "ssh-rsa": ("RSA", {}, "ssh-sha1-kex"), "ssh-dss": ("DSA", {}, "ssh-dsa-hostkey"),
}
SSHV = {
    "strong": dict(Ciphers=["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes256-ctr"], MACs=["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
                   KexAlgorithms=["curve25519-sha256", "diffie-hellman-group16-sha512"], HostKeyAlgorithms=["ssh-ed25519", "rsa-sha2-512"]),
    "weak_cbc": dict(Ciphers=["aes128-cbc", "3des-cbc", "aes256-cbc"], MACs=["hmac-sha1", "hmac-md5"], KexAlgorithms=["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"], HostKeyAlgorithms=["ssh-rsa", "ssh-dss"]),
    "weak_rc4": dict(Ciphers=["arcfour", "arcfour256", "blowfish-cbc", "cast128-cbc"], MACs=["hmac-md5"], KexAlgorithms=["diffie-hellman-group-exchange-sha1"], HostKeyAlgorithms=["ssh-dss"]),
    "mixed": dict(Ciphers=["aes256-gcm@openssh.com", "aes128-ctr", "aes128-cbc"], MACs=["hmac-sha2-256", "hmac-sha1"], KexAlgorithms=["curve25519-sha256", "diffie-hellman-group14-sha1"], HostKeyAlgorithms=["ssh-ed25519", "ssh-rsa"]),
    "pq_hybrid": dict(Ciphers=["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"], MACs=["hmac-sha2-512-etm@openssh.com"], KexAlgorithms=["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], HostKeyAlgorithms=["ssh-ed25519"]),
    "nist_only": dict(Ciphers=["aes256-ctr", "aes192-ctr", "aes128-ctr"], MACs=["hmac-sha2-512", "hmac-sha2-256"], KexAlgorithms=["ecdh-sha2-nistp384", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"], HostKeyAlgorithms=["ecdsa-sha2-nistp256", "rsa-sha2-256"]),
}
OSSH = "OpenSSH 9.6 sshd_config(5)/ssh_config(5)"


def ssh_findings(opts, where, scope=""):
    fs, ws = [], []
    seen = set()
    for k, vals in opts.items():
        for v in vals:
            alg, params, w = SSH_NAMES[v]
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                fs.append(F(alg, "config_enabled", f"{where}: {k} lists {v}{(' (' + scope + ')') if scope else ''}. {OSSH}", "config-ssh", **params))
            if w:
                ws.append(w)
    return fs, ws


for name, opts in SSHV.items():
    lines = "".join(f"{k} {','.join(v)}\n" for k, v in opts.items())
    text = f"# sshd_config ({name})\nPort 2222\nProtocol 2\nHostKey /etc/ssh/ssh_host_ed25519_key\nPermitRootLogin no\nPasswordAuthentication no\n{lines}"
    fs, ws = ssh_findings(opts, "sshd_config")
    fs.append(F("SSH-2", "config_enabled", "the file sets `Protocol 2`. " + OSSH, "config-ssh"))
    put(f"configs/ssh/sshd_config.{name}", text, f"cfg/sshd/{name}", ["config-ssh"], fs, [{"name": "SSH", "version": "2", "status": "enabled"}], weak(*ws), "OpenSSH server algorithm lists", ["weak" if ws else "strong", "sshd"])
    text = f"# ssh_config ({name})\nHost *\n  Protocol 2\n" + "".join(f"  {k} {','.join(v)}\n" for k, v in opts.items())
    put(f"configs/ssh/ssh_config.{name}", text, f"cfg/ssh_config/{name}", ["config-ssh"], fs, [{"name": "SSH", "version": "2", "status": "enabled"}], weak(*ws), "OpenSSH client algorithm lists", ["weak" if ws else "strong", "ssh_config"])
# Match / Host scope: strong globally, weak only for one Match block (and the reverse)
for name, (glob, scoped, kind) in {"strong_global_weak_match": ("strong", "weak_cbc", "Match"), "weak_global_strong_match": ("weak_cbc", "strong", "Match"), "client_host_override": ("strong", "weak_cbc", "Host")}.items():
    g, s = SSHV[glob], SSHV[scoped]
    if kind == "Match":
        text = ("Port 2222\nHostKey /etc/ssh/ssh_host_ed25519_key\n" + "".join(f"{k} {','.join(v)}\n" for k, v in g.items()) + "Match Address 10.0.0.0/8\n" + "".join(f"  {k} {','.join(v)}\n" for k, v in s.items()))
    else:
        text = ("Host *\n" + "".join(f"  {k} {','.join(v)}\n" for k, v in g.items()) + "Host legacy.example.org\n" + "".join(f"  {k} {','.join(v)}\n" for k, v in s.items()))
    fs1, ws1 = ssh_findings(g, "global section")
    fs2, ws2 = ssh_findings(s, f"{kind} block (scoped)", "scoped to the " + kind + " block only")
    seen = {(f_["algorithm"], json.dumps(f_.get("params", {}), sort_keys=True)) for f_ in fs1}
    fs = fs1 + [x for x in fs2 if (x["algorithm"], json.dumps(x.get("params", {}), sort_keys=True)) not in seen]
    put(f"configs/ssh/{'sshd_config' if kind == 'Match' else 'ssh_config'}.{name}", text, f"cfg/ssh_scope/{name}", ["config-ssh"], fs, [{"name": "SSH", "version": "2", "status": "enabled"}], weak(*(ws1 + ws2)),
        "global vs scoped algorithm lists", ["scope", kind.lower(), "weak"])

# =================================================================================================================== openssl.cnf
OSSLCNF = "OpenSSL 3.0 config(5)/SSL_CONF_cmd(3)"
for name, (minp, cs, sec, prov, en, dis, extra_w) in {
    "strong": ("TLSv1.2", "ECDHE+AESGCM:ECDHE+CHACHA20", 2, "default", ["TLSv1.2", "TLSv1.3"], ["TLSv1", "TLSv1.1"], []),
    "weak_tls10_seclevel0": ("TLSv1", "ALL:@SECLEVEL=0", 0, "default legacy", ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], [], ["weak-protocol-minimum"]),
    "legacy_provider": ("TLSv1.2", "DEFAULT:@SECLEVEL=1", 1, "default legacy", ["TLSv1.2", "TLSv1.3"], ["TLSv1", "TLSv1.1"], []),
    "fips_provider": ("TLSv1.2", "HIGH:!aNULL", 2, "fips base", ["TLSv1.2", "TLSv1.3"], ["TLSv1", "TLSv1.1"], []),
}.items():
    provs = "".join(f"{p} = {p}_sect\n" for p in prov.split())
    sects = "".join(f"[{p}_sect]\nactivate = 1\n\n" for p in prov.split())
    text = (f"openssl_conf = openssl_init\n\n[openssl_init]\nproviders = provider_sect\nssl_conf = ssl_sect\n\n[provider_sect]\n{provs}\n{sects}[ssl_sect]\nsystem_default = system_default_sect\n\n"
            f"[system_default_sect]\nMinProtocol = {minp}\nCipherString = {cs}\n")
    f, pr, ws = build(en, dis, [], [], where="[system_default_sect] MinProtocol", cite=OSSLCNF, extra_weak=extra_w)
    if "ALL" in cs:
        f.append(F("RC4", "config_enabled", "CipherString ALL:@SECLEVEL=0 enables every suite OpenSSL ships including RC4/3DES (openssl-ciphers(1): ALL, SECLEVEL 0)", "config-tls"))
        ws += weak("weak-cipher-rc4")
    put(f"configs/openssl/{name}.cnf", text, f"cfg/openssl_cnf/{name}", ["config-tls"], f, pr, ws, "openssl.cnf MinProtocol/CipherString/providers", ["weak" if ws else "strong"])

# =================================================================================================================== java.security
JSEC = "OpenJDK 17 java.security (jdk.tls.disabledAlgorithms; Oracle JDK security guide)"
JV = {
    "strong_17_default": (["SSLv3", "TLSv1", "TLSv1.1", "RC4", "DES", "MD5withRSA", "DH keySize < 1024", "EC keySize < 224", "3DES_EDE_CBC", "anon", "NULL"], "pkcs12", "unlimited"),
    "weak_empty": ([], "jks", "unlimited"),
    "weak_removed_tls10": (["SSLv3", "RC4", "DES", "MD5withRSA", "DH keySize < 1024"], "jks", "unlimited"),
    "tls13_only_disabled": (["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "RC4", "DES", "3DES_EDE_CBC"], "pkcs12", "unlimited"),
    "weak_dh512": (["SSLv3", "RC4", "DES", "MD5withRSA", "DH keySize < 512"], "pkcs12", "limited"),
}
for name, (dis, kst, pol) in JV.items():
    text = f"# java.security excerpt ({name})\njdk.tls.disabledAlgorithms={', \\\n    '.join(dis)}\n" if dis else f"# java.security excerpt ({name})\njdk.tls.disabledAlgorithms=\n"
    text += f"keystore.type={kst}\ncrypto.policy={pol}\nsecurerandom.source=file:/dev/random\njdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, RSA keySize < 1024\n"
    en = [p for p in ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3") if p not in dis]
    dd = [p for p in ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2") if p in dis]
    f, pr, ws = build(en, dd, [], [], where="jdk.tls.disabledAlgorithms", cite=JSEC + "; protocols absent from the list are enabled")
    extra = []
    for alg, key in (("RC4", "RC4"), ("DES", "DES"), ("3DES", "3DES_EDE_CBC")):
        if key in dis:
            f.append(F(alg, "config_disabled", f"jdk.tls.disabledAlgorithms lists {key}. {JSEC}", "config-tls"))
        else:
            f.append(F(alg, "config_enabled", f"jdk.tls.disabledAlgorithms does not list {key}: still negotiable. {JSEC}", "config-tls"))
            ws += weak({"RC4": "weak-cipher-rc4", "DES": "weak-cipher-des", "3DES": "weak-cipher-3des"}[alg])
    if "MD5withRSA" in dis:
        f.append(F("MD5", "config_disabled", f"jdk.tls.disabledAlgorithms lists MD5withRSA. {JSEC}", "config-tls"))
    else:
        f.append(F("MD5", "config_enabled", f"jdk.tls.disabledAlgorithms does not list MD5withRSA. {JSEC}", "config-tls"))
        ws += weak("md5-signature")
    if kst == "jks":
        ws += weak("keystore-jks-legacy")
    f.append(F(("PKCS#12" if kst == "pkcs12" else "JKS"), "config_enabled", f"keystore.type={kst}. {JSEC}", "keystore"))
    f.append(F("SHA-1", "config_disabled", "jdk.certpath.disabledAlgorithms lists SHA1 for jdkCA & TLSServer", "config-tls"))
    put(f"configs/java/java.security.{name}", text, f"cfg/java_security/{name}", ["config-tls"], f, pr, ws, "java.security disabledAlgorithms", ["weak" if ws else "strong"])

# =================================================================================================================== Spring Boot
SPR = "Spring Boot 3 server.ssl.* (documentation)"
for name, (protos, ciphers, kst) in {"strong": (["TLSv1.2", "TLSv1.3"], ["TLS_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"], "PKCS12"),
                                     "weak": (["TLSv1", "TLSv1.1", "TLSv1.2"], ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"], "JKS")}.items():
    props = f"server.port=8443\nserver.ssl.enabled=true\nserver.ssl.key-store=classpath:keystore.{kst.lower()}\nserver.ssl.key-store-type={kst}\nserver.ssl.key-store-password=changeit\nserver.ssl.protocol=TLS\nserver.ssl.enabled-protocols={','.join(protos)}\nserver.ssl.ciphers={','.join(ciphers)}\n"
    f, pr, ws = build(protos, [], ciphers, [], where="server.ssl.enabled-protocols/ciphers", cite=SPR)
    if kst == "JKS":
        ws += weak("keystore-jks-legacy")
    put(f"configs/spring/application.{name}.properties", props, f"cfg/spring/{name}", ["config-tls"], f, pr, weak(*[w["id"] for w in ws]) if ws and isinstance(ws[0], dict) else ws, "Spring server.ssl properties", ["weak" if ws else "strong", "properties"])
    ytxt = "server:\n  port: 8443\n  ssl:\n    enabled: true\n    key-store-type: " + kst + "\n    enabled-protocols: [" + ", ".join(protos) + "]\n    ciphers: [" + ", ".join(ciphers) + "]\n"
    put(f"configs/spring/application.{name}.yml", ytxt, f"cfg/spring_yml/{name}", ["config-tls"], f, pr, weak(*[w["id"] for w in ws]) if ws and isinstance(ws[0], dict) else ws, "Spring server.ssl yaml", ["weak" if ws else "strong", "yaml"])

# =================================================================================================================== Android network security config
ANDROID = "Android Network Security Configuration (developer.android.com)"
NSC = {
    "strong_pinned": ('<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n  <base-config cleartextTrafficPermitted="false">\n    <trust-anchors><certificates src="system"/></trust-anchors>\n  </base-config>\n  <domain-config>\n    <domain includeSubdomains="true">api.example.org</domain>\n    <pin-set expiration="2030-01-01"><pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin></pin-set>\n  </domain-config>\n</network-security-config>\n',
                      [F("SHA-256", "config_enabled", "<pin digest=\"SHA-256\"> in pin-set (certificate pinning digest)", "config-tls")], []),
    "weak_cleartext": ('<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n  <base-config cleartextTrafficPermitted="true">\n    <trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors>\n  </base-config>\n</network-security-config>\n',
                       [], ["cleartext-traffic-permitted", "user-ca-trusted"]),
    "weak_sha1_pin": ('<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n  <domain-config cleartextTrafficPermitted="false">\n    <domain>legacy.example.org</domain>\n    <pin-set><pin digest="SHA-1">e0IRz5Tio3GA1Xs4fUVWmH1xHDiH2dMbVtCBSkOIdqM=</pin></pin-set>\n  </domain-config>\n</network-security-config>\n',
                      [F("SHA-1", "config_enabled", "<pin digest=\"SHA-1\"> (Android NSC pin digest attribute; SHA-1 digests are accepted but legacy)", "config-tls")], ["weak-mac-sha1"]),
    "debug_overrides": ('<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>\n</network-security-config>\n', [], ["user-ca-trusted"]),
}
for name, (xml, f, ws) in NSC.items():
    put(f"configs/android/network_security_config.{name}.xml", xml, f"cfg/android_nsc/{name}", ["config-tls"], f, [], weak(*ws), "Android network_security_config.xml", ["weak" if ws else "strong", "android"])

# =================================================================================================================== Windows Schannel (.reg)
SCH = "Windows Schannel registry settings (Microsoft docs: TLS registry settings)"
for name, spec in {
    "strong": {"TLS 1.2": 1, "TLS 1.3": 1, "TLS 1.0": 0, "TLS 1.1": 0, "SSL 3.0": 0, "RC4 128/128": 0, "Triple DES 168": 0},
    "weak": {"TLS 1.0": 1, "TLS 1.1": 1, "SSL 3.0": 1, "TLS 1.2": 1, "RC4 128/128": 1, "Triple DES 168": 1},
    "legacy_off_tls12_on": {"SSL 3.0": 0, "TLS 1.0": 0, "TLS 1.1": 0, "TLS 1.2": 1, "NULL": 0},
}.items():
    blocks, f, pr, ws = ['Windows Registry Editor Version 5.00\r\n'], [], [], []
    for k, v in spec.items():
        if k.startswith(("TLS", "SSL")):
            blocks.append(f'\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\{k}\\Server]\r\n"Enabled"=dword:0000000{v}\r\n"DisabledByDefault"=dword:0000000{1 - v}\r\n')
            pn = {"TLS 1.0": "TLSv1", "TLS 1.1": "TLSv1.1", "TLS 1.2": "TLSv1.2", "TLS 1.3": "TLSv1.3", "SSL 3.0": "SSLv3"}[k]
            if v:
                ff, pp, ww = build([pn], [], [], [], where=f"Protocols\\{k}\\Server Enabled=1", cite=SCH)
            else:
                ff, pp, ww = build([], [pn], [], [], where=f"Protocols\\{k}\\Server Enabled=0", cite=SCH)
            f += ff
            pr += pp
            ws += [x["id"] for x in ww]
        else:
            blocks.append(f'\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers\\{k}]\r\n"Enabled"=dword:{"ffffffff" if v else "00000000"}\r\n')
            alg = {"RC4 128/128": "RC4", "Triple DES 168": "3DES", "NULL": None}[k]
            if alg:
                f.append(F(alg, "config_enabled" if v else "config_disabled", f"Ciphers\\{k} Enabled={'0xffffffff' if v else '0'}. {SCH}", "config-tls"))
                if v:
                    ws.append({"RC4": "weak-cipher-rc4", "3DES": "weak-cipher-3des"}[alg])
            elif v:
                ws.append("weak-cipher-null")
    put(f"configs/schannel/{name}.reg", "".join(blocks).encode("utf-16"), f"cfg/schannel/{name}", ["config-tls"], f, pr, weak(*ws), "Schannel registry export (.reg, UTF-16)", ["weak" if ws else "strong", "windows"])

# =================================================================================================================== Postfix / Dovecot
POSTFIX = "Postfix 3.8 smtpd_tls_* (postconf(5))"
for name, (prot, mand, en, dis) in {"strong": ("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1", "high", ["TLSv1.2", "TLSv1.3"], ["SSLv3", "TLSv1", "TLSv1.1"]),
                                    "weak": ("!SSLv2", "low", ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], []),
                                    "tls10": ("!SSLv2, !SSLv3", "medium", ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], ["SSLv3"])}.items():
    text = f"smtpd_tls_security_level = may\nsmtpd_tls_protocols = {prot}\nsmtpd_tls_mandatory_protocols = {prot}\nsmtpd_tls_mandatory_ciphers = {mand}\nsmtpd_tls_dh1024_param_file = /etc/postfix/dh1024.pem\n"
    f, pr, ws = build(en, dis, [], [], where="smtpd_tls_protocols", cite=POSTFIX)
    f.append(F("DH-1024", "config_enabled", "smtpd_tls_dh1024_param_file (1024-bit DH parameters named in the directive)", "config-tls"))
    ws += weak("weak-kex-dh-lt-2048")
    if mand == "low":
        ws += weak("weak-cipher-export")
    put(f"configs/postfix/main.cf.{name}", text, f"cfg/postfix/{name}", ["config-tls"], f, pr, ws if isinstance(ws, list) and ws and isinstance(ws[0], dict) else weak(*ws), "Postfix smtpd_tls_protocols", ["weak", "postfix"])
DOVECOT = "Dovecot 2.3 ssl_* settings (doc.dovecot.org)"
for name, (minp, cl, en, dis) in {"strong": ("TLSv1.2", "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384", ["TLSv1.2", "TLSv1.3"], ["TLSv1", "TLSv1.1"]),
                                  "weak": ("TLSv1", "AES128-SHA:DES-CBC3-SHA:RC4-SHA", ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], [])}.items():
    text = f"ssl = required\nssl_min_protocol = {minp}\nssl_cipher_list = {cl}\nssl_prefer_server_ciphers = yes\nssl_dh = </etc/dovecot/dh.pem\n"
    f, pr, ws = build(en, dis, cl.split(":"), [], where="ssl_min_protocol/ssl_cipher_list", cite=DOVECOT)
    put(f"configs/dovecot/dovecot.conf.{name}", text, f"cfg/dovecot/{name}", ["config-tls"], f, pr, ws, "Dovecot ssl settings", ["weak" if ws else "strong", "dovecot"])

# =================================================================================================================== OpenVPN / WireGuard / strongSwan
OVPN = "OpenVPN 2.6 reference manual (data-ciphers, auth, tls-version-min)"
for name, (cipher, auth, tlsmin, en, ws_) in {"strong": ("AES-256-GCM", "SHA512", "1.3", ["TLSv1.3"], []), "tls12_aes": ("AES-256-GCM", "SHA256", "1.2", ["TLSv1.2", "TLSv1.3"], []),
                                              "weak_bf_md5": ("BF-CBC", "MD5", "1.0", ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"], ["ssh-cbc-cipher", "weak-mac-md5"]),
                                              "weak_3des_sha1": ("DES-EDE3-CBC", "SHA1", "1.1", ["TLSv1.1", "TLSv1.2", "TLSv1.3"], ["weak-cipher-3des", "weak-mac-sha1"])}.items():
    text = f"client\ndev tun\nproto udp\nremote vpn.example.org 1194\ncipher {cipher}\nauth {auth}\ntls-version-min {tlsmin}\nremote-cert-tls server\n"
    calg = {"AES-256-GCM": "AES-256-GCM", "BF-CBC": "Blowfish-CBC", "DES-EDE3-CBC": "3DES-CBC"}[cipher]
    f, pr, ws = build(en, [], [], [], where="tls-version-min", cite=OVPN, extra=[F(calg, "config_enabled", f"cipher {cipher}. {OVPN}", "config-tls"), F({"SHA512": "SHA-512", "SHA256": "SHA-256", "MD5": "MD5", "SHA1": "SHA-1"}[auth], "config_enabled", f"auth {auth} (HMAC digest for the data channel). {OVPN}", "config-tls")])
    ws = [x for x in ws if x["id"] in ("tls-1.0-enabled", "tls-1.1-enabled")] + weak(*[w for w in ws_ if w not in ("ssh-cbc-cipher",)])
    if cipher == "BF-CBC":
        ws += weak("weak-cipher-des") if False else []
    put(f"configs/openvpn/client.{name}.ovpn", text, f"cfg/openvpn/{name}", ["config-tls"], f, pr, ws, "OpenVPN cipher/auth/tls-version-min", ["weak" if ws else "strong", "openvpn"])
text = "[Interface]\nPrivateKey = 0000000000000000000000000000000000000000000=\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = 1111111111111111111111111111111111111111111=\nPresharedKey = 2222222222222222222222222222222222222222222=\nEndpoint = vpn.example.org:51820\nAllowedIPs = 0.0.0.0/0\n"
WG = "WireGuard protocol: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s (wireguard.com/protocol)"
put("configs/wireguard/wg0.conf", text, "cfg/wireguard/wg0", ["config-tls"], [F("X25519", "config_enabled", WG, "config-tls"), F("ChaCha20-Poly1305", "config_enabled", WG, "config-tls"), F("BLAKE2s", "config_enabled", WG, "config-tls"),
    F("HKDF", "config_enabled", WG + " (HKDF with BLAKE2s)", "config-tls")], [], [], "WireGuard has no algorithm knobs: the primitives are fixed by the protocol", ["strong", "wireguard"])
SW = "strongSwan ipsec.conf(5) / swanctl proposals (ike=, esp=)"
for name, (ike, esp, fs, ws_) in {
    "strong": ("aes256gcm16-prfsha384-ecp384!", "aes256gcm16!", [("AES-256-GCM", {}), ("SHA-384", {}), ("ECDH", {"curve": "secp384r1"}), ("secp384r1", {})], []),
    "modp2048_sha256": ("aes256-sha256-modp2048!", "aes256-sha256!", [("AES-256-CBC", {}), ("SHA-256", {}), ("DH-modp2048", {})], []),
    "weak_3des_md5": ("3des-md5-modp768!", "3des-md5!", [("3DES-CBC", {}), ("MD5", {}), ("DH-modp768", {})], ["weak-cipher-3des", "weak-mac-md5", "weak-kex-dh-lt-2048"]),
    "weak_aes128_sha1_modp1024": ("aes128-sha1-modp1024!", "aes128-sha1!", [("AES-128-CBC", {}), ("SHA-1", {}), ("DH-modp1024", {})], ["weak-mac-sha1", "weak-kex-dh-lt-2048"]),
}.items():
    text = f"conn bench\n  keyexchange=ikev2\n  ike={ike}\n  esp={esp}\n  left=%defaultroute\n  right=vpn.example.org\n  auto=add\n"
    f = [F(a, "config_enabled", f"ike={ike} / esp={esp}. {SW}", "config-tls", **p) for a, p in fs]
    put(f"configs/strongswan/ipsec.conf.{name}", text, f"cfg/strongswan/{name}", ["config-tls"], f, [{"name": "IPsec-IKEv2", "version": "2", "status": "enabled"}], weak(*ws_), "strongSwan ike/esp proposals", ["weak" if ws_ else "strong", "ipsec"])
em.flush()
print("emitted", len(em.ids), "configuration inputs")
