# 0009 — Server configuration surfaces: nginx, httpd, HAProxy, OpenSSH (W4)

**Written:** 2026-10-02, alongside the implementation. **For:** `artifact_config/{nginx,apache,
haproxy,ssh}_config.py`, `tls_policy.py`, `include_resolver.py`, and the generators
`scripts/generate_ciphersuites.py` (extended) and `scripts/generate_network_policy.py`.

## The measured problem

Roadmap section 1: an `nginx.conf` with three suites, three protocols and one curve produced
nothing at all. M4 read `openssl.cnf`, `java.security`, Android netsec and Spring Boot; every
other server configuration fell through to `ARTIFACT_CONFIG_NOT_RECOGNIZED`. Two further
facts surfaced while building the gate fixture: the vendored sonar-cryptography suite table
leaves `openssl_name` empty for 187 of 348 suites (among them `RC4-MD5`, which therefore did
not decompose), and the OpenSSL-config sniff keys on words (`Ciphersuites`, `CipherString`)
that nginx's `ssl_conf_command` and Apache's `SSLOpenSSLConfCmd` also contain.

## Prior art and sources, each read for this work

| Source | Licence (file read) | Used for |
|---|---|---|
| OpenSSL `ssl3.h`, `tls1.h` (vendored `openssl-ssl-headers/2026-10-02`) | Apache-2.0 (`LICENSE.txt`) | OpenSSL names, aliases and code points for suites |
| Mozilla server-side TLS guidelines 6.0 (vendored unmodified) | MPL-2.0 (`LICENSE`) | `dh_param_size` minimum; TLS versions per level |
| ssh-audit `ssh2_kexdb.py` (vendored as `.txt`, parsed, never executed) | MIT (`LICENSE`) | SSH algorithm failures; failure text |
| IANA SSH registries (kex, enc, mac, public-key) | public (IANA terms) | registered names; kex `OK to Implement`; `HISTORIC` |
| RFC 8996 / 7568 / 6176 | read | TLS 1.0, 1.1 / SSLv3 / SSLv2 MUST NOT be used |
| RFC 9142 | read | `diffie-hellman-group1-sha1` and `-group-exchange-sha1` SHOULD NOT be implemented; 1024-bit MODP too small |
| RFC 5656 (curve identifier table) | read | `nistp256/384/521` = `secp256r1/384r1/521r1` |
| httpd 2.4 manual, `SSLProtocol` | read 2026-10-02 | `all`, `+x`, `-x`, bare `x` semantics |
| nginx `ngx_http_ssl_module`, `ngx_core_module` | read 2026-10-02 | the five directives, `include` |
| HAProxy 3.0 configuration manual | read 2026-10-02 | `ssl-min-ver`, `force-tlsvNN`, `no-tlsvNN`, `ssl-default-bind-options`, `tune.ssl.default-dh-param` |
| OpenSSH 7.5 release notes | read | SSH v.1 support being removed |

Excluded as before: Yara-Rules (GPL-2.0), signature-base (DRL 1.1), semgrep-rules
(Semgrep Rules License). Nothing in them was read for this work.

`tests/test_vendor_snapshots.py` gains the licence marker `MPL-2.0` (file-level copyleft, the
second such entry after APSL-2.0): the Mozilla JSON is vendored unmodified with its LICENSE and
read at generation time only. The scanner never reads `vendor/`; everything it needs from
these sources is compiled into `x1/network_policy_generated.py` and `x1/ciphersuites_generated.py`.

## Findings that changed the design

1. **`tune.ssl.default-dh-param` is a maximum.** The HAProxy manual says the final size
   "will try to match the size of the server's RSA key ... but will not exceed this maximum".
   A value below 2048 therefore proves the DH size is below 2048; a value above proves nothing.
   Only the first is reported.
2. **Exclusions are not enablements.** `HIGH:!aNULL:!MD5` is the *default* nginx cipher string
   (nginx manual). Reading `!MD5` as "MD5 is configured" would report the opposite of the file.
   `!x` and `-x` go to `disabled_features`.
3. **A bare `no-sslv3` in HAProxy does not enable anything.** Only `ssl-min-ver`/`ssl-max-ver`
   and `force-*` state a range; `no-*` is recorded as off. nginx's absent `ssl_protocols` and
   absent `ssl_dhparam` (the manual: DHE ciphers then "will not be used") claim nothing.
4. **Includes need a root.** `include /etc/nginx/conf.d/*.conf;` names the deployed system's
   path. Resolved against the scan root as if it were `/`, with symlinks followed and the result
   required to stay inside, plus depth, count, per-file and total-size limits and cycle cutting.
   Anything the include could not honour sets `CONFIG_INCLUDE_UNRESOLVED`; hitting a limit sets
   `CONFIG_LIMIT_REACHED`. Both are coverage *gaps*.
5. **Weak is a sourced claim.** Each flag in `ProtocolConfig.weaknesses` names its source
   (`protocol:TLSv1.0 (RFC 8996 ...)`, `cipher:RC4-MD5 (using broken RC4 cipher [ssh-audit
   FAIL_RC4]; ...)`, `ssh-kex:diffie-hellman-group1-sha1 (... IANA SSH key-exchange registry:
   SHOULD NOT (RFC 9142))`). ssh-audit's subjective failures (a "suspected" back-door, "unproven",
   "untrusted") are not counted. A test asserts no prohibited protocol is permitted at any
   Mozilla level: two independent sources for one set.

## Adopt / reject

- **Adopt:** real tokenizers (nginx) and line parsers with the formats' own semantics (Apache
  continuation and sections, HAProxy sections and bind options, OpenSSH `+`/`-`/`^` and
  wildcards); per-server effective settings with inheritance; one `ProtocolConfig` per enabled
  version and one for the cipher policy; `ssh` as a second `protocolProperties.type`.
- **Reject:** claiming a default when the file is silent; expanding `HIGH` / `DEFAULT` into a
  suite list (OpenSSL's expansion depends on the build); flagging every `weak`-rated suite (224
  of 348 are, including ordinary CBC suites) -- only `insecure` ones and the named algorithms
  are flagged; `Match`/`Host` scoping in SSH (read flat).

## Not done

- OpenSSH public/private key files, and `known_hosts`: roadmap W4 lists them; not in this change.
- `ssl_certificate` / `SSLCertificateFile` / `crt` are not followed (certificates already have
  their own scanner when present in the scan).
- Apache `SSLProxy*`, nginx `proxy_ssl_*`, HAProxy `server ... ssl` (client-side TLS settings).
- A standalone `dhparam.pem` is not reported as its own finding; only configurations that point at
  one are (CycloneDX `relatedCryptoMaterialType` has no value for DH parameters but `other`).
- Mozilla's cipher lists are vendored but not yet used to rate a suite `old`/`intermediate`.
