# Research dossier — Phase C (symbol harvest) and Phase D (external import)

**Written:** 2026-09-26. **Status:** research complete, implementation not started.
Required reading before either phase begins, per this project's rule that no module
starts without prior art, its numbers, and verified licences written down first.

Every number below was measured against the real upstream during this pass, not taken
from the expansion plan's estimates. Three of them overturn what that plan assumed.

## Licences — verified against the actual files, not from memory

| Source | Verified how | Result |
|---|---|---|
| OpenSSL `util/libcrypto.num` | fetched `LICENSE.txt` at tag `openssl-3.5.8`; contains the Apache-2.0 text | **Apache-2.0** — permitted |
| mandiant/capa-rules | fetched `LICENSE.txt` at `master`; contains the Apache-2.0 text | **Apache-2.0** — permitted |
| PQCA/sonar-cryptography | `LICENSE` 404s; the file is `LICENSE.txt`, and the GitHub licence API reports `Apache-2.0` for the repo | **Apache-2.0** — permitted (vendor `LICENSE.txt` alongside the snapshot) |

Still excluded, unchanged: `Yara-Rules/rules` (GPLv2) and Neo23x0 `signature-base`
(DRL 1.1), per the expansion plan's binding licensing constraint.

## Finding 1 — capability cutovers cannot be generated, and the reason is not the one on record

The expansion plan blames the `master`-branch renumbering: every entry in the vendored
snapshot carries `4_0_0`, so version deltas are unreadable. That is real and confirmed
(5,717 entries, all `4_0_0`), and harvesting per tag does fix it — `openssl-3.5.8`'s
manifest carries 9 distinct introduction tags (3_0_0: 5427, 3_5_0: 190, 3_4_0: 186,
3_2_0: 103, 3_3_0: 12).

**But fixing it does not deliver capability cutovers.** Searched the per-tag manifest
for the PQC algorithms the OpenSSL 3.5.0 cutover claims:

```
ML-KEM  -> no exported symbol
ML-DSA  -> no exported symbol
SLH-DSA -> no exported symbol
```

OpenSSL 3.x delivers algorithms through **providers**, reached via the generic EVP
interface (`EVP_PKEY_keygen` with the string `"ML-KEM-768"`), so a new algorithm adds no
new export to date-stamp. Inspecting what the version tags actually mark confirms it:
3_5_0's 190 additions are API plumbing (`EVP_CipherPipelineEncryptInit`,
`CMS_EnvelopedData_dup`), 3_4_0's are atomics and `_dup` helpers. The manifest answers
"when did this *API* appear", never "when did this library gain this *algorithm*".

**Consequence:** `library_profiles.py`'s three hand-cited `capability_cutovers` stand on
release notes **by necessity, not by laziness**, and the compiler's "library capability
table" output stays blocked on a source that does not exist. Phase C must be justified by
symbol density alone. Recording this so nobody re-attempts it a third time.

## Finding 2 — most of capa's crypto rules are unusable until N4 exists

Surveyed all 51 rules under capa-rules' encryption/hashing/certificate namespaces and
counted feature kinds:

| Feature kind | Rules using it | Consumer here |
|---|--:|---|
| `number` | 39 | none — needs disassembly (N4) |
| `api` | 17 | **yes** — symbol markers, .NET table |
| `bytes` | 13 | **yes** — `FixedByteMarker` |
| `characteristic` | 11 | none — needs N4 |
| `mnemonic` | 11 | none — needs N4 |
| `match` (rule composition) | 10 | none |
| `string` | 5 | partly |

capa is a *code-heuristic* engine: its crypto rules are written against instruction
mnemonics, immediate values and basic-block structure, which is precisely the N4 tier
this project has not built (see `docs/plans/native-tiers-n1-n4-n5-n6.md`). The expansion
plan's "~20 crypto families, translate the constant and API features into profile
fields" over-reads what is importable **today**.

**The importable subset, measured:**

- **34 distinct API names** across 17 rules — Windows CryptoAPI (`CryptEncrypt`,
  `CryptAcquireContext`, `CryptImportKey`, `CryptDeriveKey`, `advapi32.CryptCreateHash`)
  and .NET (`System.Security.Cryptography.HashAlgorithm::ComputeHash`). These land in
  the .NET call-site table (19 entries today) and alongside the CNG hook table.
- **13 rules carrying real constant tables**, several for algorithms with **no profile
  here at all**: Twofish `Q0`, Camellia `libgcrypt_sp1110`, Skipjack `FTable`,
  Sosemanuk `mul_a`, Blowfish P-array, and **24 separate DES S-box byte features**.

That DES set is worth a note: this project already established that FIPS 46-3's published
S-boxes appear in **0 of 84** corpus artifacts, and ships OpenSSL's P-composed
`DES_SPtrans` instead. capa carrying the raw S-boxes is a second source for the table we
already decided not to ship — useful as corroboration for the existing analysis, not as a
new marker. Any import must re-run the corpus check before adding one.

## Finding 3 — sonar-cryptography's real value is not its rules

The expansion plan frames this as "the de facto CBOM community rule base for Java/Python/Go
API → algorithm; compare against our JVM/DEX/.NET tables". Its rules are Java source
under `rules/src` and per-language trees (`java/`, `python/`, `go/`, `csharp/`), which
means importing them is a Java-source-parsing exercise with a poor effort/yield ratio.

The high-value artifact is `mapper/ciphersuites.json` (123 KB), which decomposes every
TLS cipher suite into its constituent algorithms:

```json
"TLS_AES_128_CCM_8_SHA256": {
  "gnutls_name": "", "openssl_name": "", "hex_byte_1": "0x13", "hex_byte_2": "0x05",
  "protocol_version": "TLS", "kex_algorithm": "-", "auth_algorithm": "-",
  "enc_algorithm": "...", "hash_algorithm": "..."
}
```

This is exactly the layer our vendored IANA table lacks. We carry 356 suites as **names
and code points only**; M4 and M6 both recover suite names at runtime
(`SSL_CIPHER_get_name`) and today can say only "this suite was negotiated", not "therefore
ECDHE + RSA + AES-128-GCM + SHA-256 were used". The decomposition turns one observed
suite into four algorithm findings, and it carries OpenSSL and GnuTLS alternate spellings
for free — which is a second, independent naming source for the normalization table.

## What this means for scope

**Phase C — corpus symbol harvest.** Justified by density only (82 symbols / 41 profiles,
~2.0 each, OpenSSL-centric). Needs, and none of it needs the network:
- an `ar` archive reader — corpus artifacts are `!<arch>` static libraries, confirmed;
- ELF `.symtab`/`.strtab` parsing — `native/elf.py` reads `.dynsym` only, which static
  objects do not have;
- cross-check against per-tag OpenSSL manifests for the `confirmed` /
  `documented_not_observed` / `observed_undocumented` agreement labels.

**Phase D — external import.** Two vendored snapshots, both Apache-2.0:
- `sonar-cryptography` `mapper/ciphersuites.json` -> TLS suite decomposition. Highest
  value per unit of work in either phase, and a genuinely new capability rather than more
  of one we have.
- `capa-rules` -> the 34 API names and the byte tables for algorithms we lack, each
  re-checked against the corpus before it ships, with `sources` naming the upstream rule.

Everything else capa carries waits for N4, and is recorded as waiting rather than quietly
dropped.

## Sources

- OpenSSL export manifests — `util/libcrypto.num` per release tag (Apache-2.0). Harvest
  from tags; `master` renumbers every entry to the next major.
- mandiant/capa-rules — <https://github.com/mandiant/capa-rules> (Apache-2.0), surveyed
  at `master`, 51 crypto-namespace rules.
- PQCA/sonar-cryptography — <https://github.com/PQCA/sonar-cryptography> (Apache-2.0),
  `mapper/ciphersuites.json` at `main`.
- Prior decisions this dossier builds on: `docs/x1-knowledge-base.md` (DES S-box
  measurement, the "check real binaries before shipping a constant" rule) and
  `docs/plans/x1-knowledge-base-expansion.md` §"Source policy" (three-source agreement
  labels for Tier 4).
