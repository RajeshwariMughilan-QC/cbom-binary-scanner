# 0032 — Keys and certificates inside binaries and packages: code signing and embedded DER

**Written:** 2026-11-12. **Status:** done 2026-11-12 (results in section 9; decisions in section 8).
**For:** the static scan (not `--ghidra`): every certificate and key a binary or package carries
becomes an inventory item with its properties. Inventory only.

## Why

The CBOM already lists certificates and keys found as **files** (PEM anywhere in any file, DER by
extension, PKCS#12, JKS / JCEKS, SSH, PuTTY, GPG -- `artifact_config/`). Measured today
(2026-11-12) it misses the two places most programs carry them:

| Sample | What it carries | Reported today |
|---|---|---|
| `git-bash.exe` (Git for Windows, Authenticode-signed) | a PKCS#7 signature with the signer's certificate chain, in the PE certificate table | algorithm "RSA" from OIDs; **no certificate** |
| bench `a09_dh_2048/app.apk` (signed, v1 + v2) | `META-INF/ANDROIDD.RSA` (PKCS#7) and the APK Signing Block | the app's DH use; **no certificate** |
| a binary with a DER certificate or key compiled in (CA pins, embedded test keys) | raw ASN.1, no PEM armour, no file name | nothing (DER is recognised only as a whole `.der`/`.cer`/`.crt` file) |

## 1. Sources and prior art

| Source | What it gives | Licence | Use |
|---|---|---|---|
| Microsoft, *Windows Authenticode Portable Executable Signature Format* (PE/COFF spec, "The Attribute Certificate Table") | `IMAGE_DIRECTORY_ENTRY_SECURITY` -> `WIN_CERTIFICATE {dwLength, wRevision, wCertificateType=2 (PKCS_SIGNED_DATA), bCertificate}`, 8-byte aligned entries | public spec | the reader |
| AOSP, *APK Signature Scheme v2 / v3 / v3.1* (source.android.com) | the `APK Sig Block 42` before the ZIP central directory: id-value pairs `0x7109871a` (v2), `0xf05368c0` (v3), `0x1b93ad61` (v3.1), each signer's DER certificates | Apache-2.0 docs | the reader |
| JAR File Specification (Oracle), signed JAR | `META-INF/*.RSA` / `*.DSA` / `*.EC`: PKCS#7 SignedData (also APK v1) | public spec | the reader |
| ITU-T X.690 (DER), RFC 5280 / 5652 / 5208 / 5958 | certificate, SignedData, PKCS#8 structures; definite lengths | standards | the embedded-DER finder's checks |
| `cryptography` (already the optional `certs` extra) | `pkcs7.load_der_pkcs7_certificates`, `x509.load_der_x509_certificate`, `load_der_private_key` / `load_der_public_key` | Apache-2.0 / BSD | parsing (no new dependency) |
| Tools that read the same: `osslsigncode`, Sysinternals `sigcheck`, `apksigner verify --print-certs`, LIEF, `signify` | signer certificates of PE / APK | GPL-3 / proprietary / Apache-2.0 / Apache-2.0 / MIT | cross-checks in the study, not vendored |
| CBOMkit-theia (PQCA) -- a bench adapter here | certificates and keys found as files in container images | Apache-2.0 | the comparison point: files, not signatures or embedded DER |

No published tool inventories code-signing certificates *as CBOM assets*; signature tools verify
them, CBOM tools stop at files.

## 2. What the bytes contain

1. **PE:** the certificate table is outside the mapped image (a file offset, not an RVA); usually
   one `WIN_CERTIFICATE` of type 2; dual-signed files nest a second SignedData in an unsigned
   attribute (`1.3.6.1.4.1.311.2.4.1`); timestamp countersignatures carry the TSA's chain.
2. **APK:** v1 is the JAR's `META-INF/*.RSA`; v2+ keeps per-signer certificate lists in the
   signing block, found from the ZIP end-of-central-directory (block size, then the magic
   `APK Sig Block 42`); a key rotation (v3 proof-of-rotation) lists previous signers too.
3. **Embedded DER:** a certificate starts `30 82 LL LL 30 82 LL LL A0 03 02 01 02` (a v3
   TBSCertificate); a PKCS#8 private key `30 82 .. 02 01 00 30 ..`; a SubjectPublicKeyInfo
   `30 82 .. 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 ..` (RSA) / `.. 2A 86 48 CE 3D 02 01 ..` (EC).
   A candidate counts only if the nested lengths are consistent **and** `cryptography` parses
   it -- the negative-control gate (0028) guards the precision.

## 3. Design

- `artifact_config/signatures.py`: `pe_signers(data)`, `apk_signers(data)`, `jar_signers(member)`
  -> certificates (signer and chain; timestamp chain marked), each a `CertificateMaterial` with a
  new optional `purpose` ("code-signing", "timestamping", "embedded") written as a `cbom:`
  property. Wired into the pipeline for PE, APK / JAR, and their archive members.
- `artifact_config/der_scan.py`: the embedded-DER finder over any binary not already parsed as a
  certificate / key file: certificates -> `CertificateMaterial(purpose="embedded")`, keys ->
  `RelatedCryptoMaterial` (type, algorithm, size; **never the key bytes**). Caps: a size limit per
  file and per finding count, recorded as coverage when reached.
- Duplicates (the same certificate in a chain twice, or in PEM and DER) collapse by SHA-256 of
  the DER.
- No change to the `--ghidra` pass.

## 4. Measurement plan

1. Ground truth: crypto-bench gains signed PE (osslsigncode, RSA and ECDSA, dual-signed,
   timestamped), APK (v1, v2, v3 with rotation), signed JAR, and native programs with an
   embedded DER certificate / private key / public key (C arrays, Go `embed` of DER) -- truth
   from the generating commands (subject, issuer, serial, key, signature algorithm, dates).
   **wrong = 0**; recall per container type.
2. Negative gate (0028): unchanged expected (no certificate claimed in the 803 / 204 inputs);
   any new hit is a precision bug.
3. Real programs: Windows (System32 and installed apps, catalog-signed vs embedded), Ubuntu APKs
   / JARs from the bench's real sets: counts of certificates found, compared with `sigcheck` /
   `apksigner --print-certs` on the same files.

## 5. Expected gaps

Catalog-signed Windows files (the signature is in a `.cat`, not the file); Mach-O code
signatures (Apple is v2); certificates in compressed / encrypted resources; keys in proprietary
formats; symmetric keys as raw bytes (not decidable from bytes alone -- not attempted).

## 6. Effort

Medium: two small readers (PE certificate table, APK signing block), a JAR member hook, a DER
finder with strict checks, the `purpose` property, bench generators and the study.

## 7. Questions for the user

1. **Code-signing certificates as inventory items** (signer + chain + timestamp authority, each a
   certificate component with `purpose`)? Recommended: yes, signer and chain; timestamp chain
   marked as such.
2. **Embedded DER keys:** report private keys found compiled into a binary as
   `related-crypto-material` (algorithm, size; never the bytes)? Recommended: yes.
3. **Mach-O signatures** stay with Apple (v2)? Recommended: yes.

## 8. Decisions (2026-11-12)

1. Code-signing certificates are inventory items: the signer and its chain, `purpose` =
   code-signing; timestamp-authority certificates marked `timestamping`.
2. Keys found compiled into binaries are reported as related crypto material -- type, algorithm,
   size -- never the key bytes.
3. Mach-O code signatures stay with Apple (v2).

## 9. Results (2026-11-12)

**Built.** `artifact_config/der_scan.py` (the embedded-DER finder: certificates with two- or
one-byte DER lengths, PKCS#8 / PKCS#1 / SEC1 private keys, SubjectPublicKeyInfo for RSA, EC,
Ed25519 / Ed448 / X25519 / X448; bounded at 20,000 parse attempts and 500 findings per file,
`derScanLimitReached` when a bound stops it) and `artifact_config/signatures.py` (the PE
certificate table, the APK Signing Block, `META-INF/*.RSA|DSA|EC`). `CertificateMaterial`
gained `purpose`, written as `cbom:certificate_purpose`. Hooked into the artifact scan ahead of
the format sniffing, for executables (ELF, PE, Mach-O magic), ZIP-based packages and JAR
signature members; the existing PEM scan of a binary now runs alongside, not instead.

**What the checks found while building:** a timestamp authority's small EC certificate uses
one-byte DER lengths (`30 81`), which a first pattern required two-byte (found by the unit
test); OpenSSL writes EC private keys as SEC1 (`ECPrivateKey`, version 1), which a first
pattern (PKCS#8 version 0 only) missed (found by the compiled-program study).

**1. Windows Authenticode, real programs** (this machine: Git for Windows, VS Code and its
bundled tools, Eclipse Adoptium JDKs, Python, Docker, ...; 1,049 validly signed files with an
embedded signature found, 50 sampled across 14 signers), against Windows' own
`Get-AuthenticodeSignature`:

| | files | exact |
|---|--:|--:|
| signer certificate (serial, subject; purpose `code-signing`) | 50 | **50** |
| timestamp authority certificate (purpose `timestamping`) | 50 | **50** |

604 certificates read in all (signer chains, dual signatures, timestamp chains).

**2. APK:** the bench's `a09_dh_2048/app.apk` signer against `keytool -printcert -jarfile`:
subject, serial `9fe24565e1aada0f`, expiry 2054-02-25, SHA256withRSA, RSA 2048 -- exact. The
v2 signing block and v1 member paths are also unit-tested on built inputs.

**3. DER compiled into programs:** a C program with a certificate, an EC P-384 private key
(SEC1, as OpenSSL writes it) and an RSA-3072 public key as constant arrays, built x86-64 gcc
-O0 / -O2 / stripped and aarch64 clang -O2: **12 / 12** found (3 items x 4 builds), the
certificate as `embedded`, the keys as private-key 384 / public-key 3072 -- no key bytes in the
output.

**4. Negative gate (0028):** 803 crypto-free inputs: no certificate or key claimed; the
result is unchanged (the 2 known SQLite ChaCha20 hits).

**Not measured on real files yet:** signed JARs from the field (unit-tested on a built PKCS#7);
APK v3 key rotation (the finder takes every certificate in the block, rotation included).
