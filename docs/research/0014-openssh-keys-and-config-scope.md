# 0014 — OpenSSH key files and `Match`/`Host` scope

**Written:** 2026-10-03. **For:** `artifact_config/ssh_keys.py` and the scoping added to
`artifact_config/ssh_config.py`. **Extends:** [0009](0009-server-config-surfaces.md).

## The problem

An SSH estate's keys are not in `sshd_config`: they sit in `~/.ssh/id_*`, `*.pub`,
`authorized_keys`, `known_hosts` and `/etc/ssh/ssh_host_*_key`. Before this change the scanner
read none of them (only PKCS#1/PKCS#8/SEC1 PEM, without naming the key algorithm), so a fleet of
1024-bit DSA host keys or unencrypted private keys was invisible. Separately, 0009 read `Match`
and `Host` blocks flat, so `Ciphers 3des-cbc` under `Match User legacy` was reported exactly as
if it applied to every connection.

## Sources, licences read from the vendored files

- **openssh-portable V_9_9_P1** — new snapshot `vendor/openssh-key-format/2026-10-03/`:
  `PROTOCOL.key` (the openssh-key-v1 layout: `AUTH_MAGIC "openssh-key-v1"`, string
  `ciphername`, string `kdfname`, string `kdfoptions` = salt + uint32 rounds for `bcrypt`,
  uint32 N, N public-key blobs; §5 "cipher none and KDF none" for unencrypted keys),
  `sshkey.c` (`MARK_BEGIN "-----BEGIN OPENSSH PRIVATE KEY-----"`, `AUTH_MAGIC`, `KDFNAME`),
  `PROTOCOL.certkeys` (certificate key types, CA keys in `known_hosts`/`authorized_keys`).
  Licence: `LICENCE` — "all components are under a BSD licence, or a licence more free than
  that". Tests assert every format literal in the parser occurs in these files.
- **Key-type names and verdicts** reuse 0009's sources unchanged: IANA SSH public-key names,
  ssh-audit's kexdb (MIT) for flags (`ssh-dss` -> FAIL_1024BIT_MODULUS).
- **Key sizes** come from `cryptography`'s own SSH loaders (`load_ssh_public_key`), the same
  "never guess" helper certificates use; a type it cannot load keeps `size_bits=None`.
- **Prior art:** ssh-audit (checks a server's offered host keys, not files), `ssh-keygen -l`
  (fingerprint/size of one file), GitHub/Gitleaks secret scanners (detect the PEM armour only,
  no type, size or cipher). None reports cipher/KDF of an openssh-key-v1 container without
  the passphrase; the header is plaintext by design (PROTOCOL.key §1), so we can.

## Rules

1. A public key is a token naming a known SSH key type followed by base64 whose decoded blob
   begins with the same type string. The surrounding line grammar (`authorized_keys` options,
   `known_hosts` host patterns, `@cert-authority`/`@revoked` markers, `.pub` comments) is
   therefore irrelevant and is not parsed; the blob self-verifies.
2. openssh-key-v1: the header is parsed to the first public-key blob; cipher, KDF and bcrypt
   rounds are reported. `cipher none` is flagged "unencrypted private key (PROTOCOL.key §5)".
   A non-`none` cipher is also checked against ssh-audit's cipher verdicts.
3. Key algorithm names: `algorithms_of("key", type)` from 0009, minus the hash a *signature*
   name implies (an `ssh-rsa` key blob is used with rsa-sha2-256/512 too, so SHA-1 is not a
   property of the key). Weakness flags likewise are not taken from `ssh-rsa`'s SHA-1 verdict.
4. PEM `DSA PRIVATE KEY` joins the recognised armours; PEM keys now carry their algorithm.
5. Scope: `Match`/`Host` opens a block until the next one or end of file; `Host *` and
   `Match all` are global. A weakness set in a block is suffixed `[Match User legacy]`;
   the same name set globally and in a block yields both.

## Not done

- RSA key-size flags (e.g. < 2048): no vendored source states the threshold for SSH keys.
- Private-key bodies are never decrypted; encrypted PEM (`Proc-Type: 4,ENCRYPTED`) is sized
  only when `cryptography` can do so without a password.
