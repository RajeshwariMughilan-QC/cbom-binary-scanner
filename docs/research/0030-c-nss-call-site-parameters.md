# 0030 — C call-site parameters, NSS: PKCS#11 mechanisms, OID tags, TLS settings

**Written:** 2026-11-12. **Status:** done 2026-11-12 (results in section 8). Vendoring with MPL-2.0 notices approved
2026-11-12; the choices in section 7 are the recommended defaults, shown to the user.
**For:** the optional `--ghidra` pass (`params/`): what a native binary's calls into Mozilla
NSS (`libnss3.so`, `libssl3.so`, `libsmime3.so`) choose. Inventory facts only.

## Why

NSS is the crypto library of Firefox, Thunderbird, LibreOffice, Evolution, the Red Hat / Fedora
system tools and the `certutil` family; on Ubuntu 24.04 **80 packages** depend on `libnss3`
(3.98, `apt-cache rdepends`). NSS names algorithms by **number** at the call: a PKCS#11
mechanism (`PK11_KeyGen(slot, CKM_AES_KEY_GEN, NULL, 32, NULL)`), an OID tag
(`PK11_CreateDigestContext(SEC_OID_SHA256)`), a hash type (`HASH_Create(HASH_AlgSHA256)`), a
TLS suite id (`SSL_CipherPrefSet(fd, TLS_AES_128_GCM_SHA256, PR_TRUE)`). The static scan sees
"NSS present"; this pass says which mechanism, which size, which TLS versions and suites.

## 1. Sources

| Source | Content | Licence | Use |
|---|---|---|---|
| QuantShield KB `C/crypto_api_spec/nss_crypto_api_spec.csv` (commit `cd86e31`) | 52 rows, **20 decision points**: `PK11_KeyGen`, `PK11_TokenKeyGen`, `PK11_ImportSymKey`, `PK11_CreateContextBySymKey`, `PK11_CreateDigestContext`, `PK11_GenerateKeyPair`, `PK11_CreatePBEV2AlgorithmID`, `HASH_Create`, `SECKEY_Create{RSA,EC,DH}PrivateKey`, `SGN_NewContext`, `VFY_CreateContext`, `SSL_ImportFD`, `SSL_VersionRange{Set,SetDefault}`, `SSL_CipherPref{Set,SetDefault}`, `SSL_Option{Set,SetDefault}` | internal; header-derived rows inherit MPL-2.0 | coverage denominator |
| KB `C/nss/` | headers of NSS 3.28 / 3.79 / 3.129 (`pk11pub.h`, `secoidt.h`, `hasht.h`, `pkcs11t.h`, `ssl.h`, `sslproto.h`, `sslt.h`, `keythi.h`, `blapit.h` ...), function lists, `NOTES.md` | MPL-2.0 | cross-check |
| **NSS itself** (github.com/mozilla/nss; master is 3.134 beta) | the same headers plus `lib/util/pkcs11n.h` (NSS vendor mechanisms) at chosen releases | **MPL-2.0**, vendored with the notices (user's decision 2026-11-12) | numbers and names, through a generator |
| PQCA sonar-cryptography, CodeQL | no NSS | -- | none |

## 2. Prior art

No published tool reads NSS parameters from binaries; source-level rules (the KB, Semgrep)
stop at the API name. CryptoREX (RAID 2019) covered OpenSSL-style APIs in firmware, not NSS.

## 3. What the binary contains (verified)

1. **No release families needed.** The sonames never change (`libnss3.so`, `libssl3.so`), so a
   binary cannot name its NSS release -- but the numbers do not move either: the `SECOidTag`
   enum has an explicit value on every entry and only grows at the end (3.28: 357 tags, 3.79:
   364, 3.129: 400 -- checked: every 3.28 name keeps its number in 3.129), `HASH_HashType` only
   appends (SHA3 at 8 - 11), PKCS#11 mechanism numbers are the OASIS standard's, TLS suite ids
   are IANA's. The generator checks "one name, one number" across every vendored release; a
   name that changed would be dropped, not guessed.
2. **The choice is a constant at the call** (an enum or `#define` number): the existing `int`
   fact. Sizes are ints (`PK11_KeyGen` keySize in bytes, `SECKEY_CreateRSAPrivateKey` bits).
3. **Two structs on the stack**: `PK11RSAGenParams { int keySizeInBits; unsigned long pe; }`
   passed to `PK11_GenerateKeyPair`, and `SSLVersionRange { PRUint16 min, max; }` passed to
   `SSL_VersionRangeSet(Default)`: the `mem` fact of 0021 / 0022.
4. **Enable / disable calls**: `SSL_CipherPrefSet(fd, suite, PR_TRUE)` enables a suite,
   `PR_FALSE` disables it; `SSL_OptionSet(fd, SSL_ENABLE_SSL3, PR_TRUE)` enables SSL 3.0. Only the
   enabling form is a configured value (`when` conditions on the third argument, 0020's
   mechanism).

## 4. Design (additive)

- **Vendored** (`vendor_fetch.py`, source `nss-api-headers`): `secoidt.h`, `hasht.h`,
  `pkcs11t.h`, `pkcs11n.h`, `sslproto.h`, `ssl.h`, `sslt.h`, `pk11pub.h`, `keythi.h`, `cryptohi.h`,
  `secmod.h` and the MPL-2.0 `COPYING` at NSS 3.28, 3.79, 3.98 (Ubuntu 24.04), 3.101 (ESR) and the
  newest RTM tag.
- **Generator** `scripts/generate_c_param_rules_nss.py` -> `c_rules_nss.toml`,
  `nss_tables_generated.json`: CKM number -> algorithm (+ mode, key-gen / key-pair-gen flags);
  SEC_OID tag -> algorithm / hash / curve (from the tag names: `SEC_OID_AES_256_GCM`,
  `SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION`, `SEC_OID_SECG_EC_SECP384R1`); HASH_Alg -> hash;
  SSL suite id -> IANA name; SSL version numbers; `SSL_ENABLE_*` option numbers. Names are
  mapped by table rules written once in the generator (as libsodium's), numbers always read.
- **Rules**: the 20 decision points: mechanism / OID / hash / suite as `algorithm` (or
  `hash_algorithm`, `curve`, `cipher_suites`), key sizes (`PK11_KeyGen` arg 4 bytes,
  `SECKEY_CreateRSAPrivateKey` arg 1 bits, `PK11RSAGenParams.keySizeInBits` via `mem`), PBEv2
  (`PK11_CreatePBEV2AlgorithmID` cipher, PRF, key length, iterations), TLS versions from
  `SSLVersionRange` (`mem`), enabled suites and protocols (`when` arg 3 = 1).
  `SSL_ImportFD` and `SECKEY_Create{EC,DH}PrivateKey` (parameters as DER / structs from data)
  are explained decision points.
- **No engine change** expected (ints, `mem`, `when` exist).

## 5. Measurement plan

1. API coverage: 20 KB decision points.
2. Ground truth: `crypto-bench/studies/cparams` programs `n01`-`n06` (symmetric key gen and
   contexts, digests / HASH, RSA / EC key pairs incl. the params struct, sign / verify OIDs,
   PBEv2, TLS versions + suites + options; a run-time choice; a helper) built against NSS 3.98
   (Ubuntu's libnss3-dev headers in a WSL build directory, nothing installed system-wide) and
   the newest release, x86-64 -O0 / -O2 / stripped + aarch64 -O2. **wrong = 0**.
3. Real programs: Ubuntu 24.04's packages that depend on `libnss3` (apt-get download +
   dpkg-deb -x, nothing installed).

## 6. Expected gaps

- Mechanisms chosen from a PKCS#11 module at run time, NSS policy files
  (`/etc/crypto-policies`, `nss.config`): run time, not read.
- Keys / parameters inside DER or PEM data (`SECKEY_ImportDERPublicKey`, EC params as DER):
  data, the keys-and-certificates workstream.
- Firefox / Thunderbird ship as snaps on Ubuntu and are not in the apt set.

## 7. Choices taken (recommended defaults)

1. Release set as section 4.
2. `SSL_CipherPrefSet(..., PR_FALSE)` (disabling a suite) is not reported as a suite in use.
3. A mechanism that only names a family (`CKM_AES_KEY_GEN` + 32 bytes) is reported as the
   family plus the key size (`AES`, 256 bits), as the OpenSSL rules do.

## 8. Results (2026-11-12)

**Built.** `scripts/generate_c_param_rules_nss.py` reads NSS 3.28, 3.79, 3.98, 3.101 and 3.133
and writes `nss_tables_generated.json` -- **198 mechanism numbers**, **74 OID tags**, 11 hash
types, 132 TLS suites, 6 protocol versions, 2 SSL options -- and `c_rules_nss.toml` (27 rules:
the 20 KB decision points, the RSA key-pair rule on `PK11RSAGenParams`, enabled-suite and
SSL 2 / SSL 3 option rules).

**What the checks found:**

- **One number moved:** `CKM_TLS12_MAC` is 996 in 3.28 and 984 from 3.79 (PKCS#11 3.0's value).
  It and every name at either number are left out; nothing else changed number in any table.
- The name parser recognises 198 of 545 mechanism names and 74 of 400 OID tags; the rest are
  non-algorithm OIDs (certificate extensions, PKCS#12 bag types, attribute types) or mechanisms
  whose name does not fix one algorithm (`CKM_EC_MONTGOMERY_KEY_PAIR_GEN`: X25519 or X448; the
  Netscape-era PBE schemes): unread, never guessed.
- Corpus deviation from section 5: one NSS release (Ubuntu 24.04's 3.98, from the archive's
  .deb files) instead of two -- the numbers are checked identical across 3.28 - 3.133, so a
  second release would test the same table.

**1. API coverage:** **20/20** KB decision points.

**2. Ground truth** (`n01` - `n07`; NSS 3.98; x86-64 gcc -O0 / -O2 / stripped, aarch64 clang
-O2; 28 binaries, all analysed):

| | expectations | exact | wrong | missed |
|---|--:|--:|--:|--:|
| all | 136 | **136 (100%)** | **0** | 0 |

Including the RSA size from `PK11RSAGenParams` on the stack, an EC key pair (DER parameters:
no size reported, correctly), version ranges from `SSLVersionRange` on the stack, an enabled and
a disabled suite (only the enabled one reported), SSL 3.0 enabled through `SSL_OptionSet`, and
a mechanism chosen at run time (no value). Spurious values: **0**. The whole C corpus (610
binaries) stays at 0 wrong.

**3. Real programs:** Ubuntu 24.04's `libnss3` users (80 packages) -- queued after the
libsodium real-program run; numbers added here when done.
