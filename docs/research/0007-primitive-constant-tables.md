# 0007 — Constant tables for the remaining primitives (W5)

**Written:** 2026-10-02. **For:** `scripts/generate_primitive_tables.py` and the
`x1/primitive_tables_generated.py` it writes. **Extends:** the X1 Tier 3 rule
(`docs/plans/x1-knowledge-base-expansion.md`) and roadmap W5.

## The measured problem

`scripts/reference_recall.py` against the blind reference inventory, before this work
(2026-10-02, branch `coverage-gaps`): unstripped 483/497 = 97.2%, stripped 88/99 = 88.9%.
The stripped misses that are constant-shaped, from `--misses`: OpenSSL `aria, camellia, rc2,
seed, sm3, whirlpool`; BoringSSL `rc2`. The unstripped misses that are constant-shaped:
Botan `gost2814789, idea, seed`; GnuTLS `kuznyechik`. In every one the analyst's evidence is
a table or constant at a recorded file offset (`native_reference.json`), so the data is in
the binary and our catalogue simply does not carry it. Separately, BLAKE2b's IV is SHA-512's
IV (RFC 7693 §2.6), so a bare IV marker reports SHA-512 on a BLAKE2-only build.

## Prior art, verified

- **capa-rules (Mandiant), Apache-2.0** — `vendor/capa-rules/2026-09-26/LICENSE.txt` read:
  Apache License 2.0. Already vendored for Camellia's S-box. Their rule set is
  byte-pattern based per algorithm, which is what this tier is; nothing new to adopt.
- **findcrypt-yara (polymorf), BSD-3-Clause** — licence recorded in the roadmap source
  register (read from the file 2026-09-30). Used as a *cross-check list of which tables
  matter*, never as imported data: the roadmap notes much of it is malware-family specific.
- **Excluded, unchanged:** ghidra-findcrypt (GPL-3.0), Yara-Rules (GPL-2.0),
  signature-base (DRL 1.1), cve-bin-tool (GPL-3.0). No table here was read from them.
- **The standards themselves** (new vendor snapshot `vendor/ietf-cipher-specs/2026-10-02/`):
  RFC 2268 (RC2), 3713 (Camellia), 4269 (SEED), 4357 (GOST 28147-89 parameter sets),
  5794 (ARIA), 6986 (Streebog), 7693 (BLAKE2), 7801 (Kuznyechik), 8891 (Magma) and
  draft-sca-cfrg-sm3-02. Licence read from each file's own notice: RFC 2268/3713/4269/4357
  carry the Internet Society "Full Copyright Statement" (copies permitted unmodified, with
  the notice); RFC 5794 onward and the draft carry "Copyright (c) <year> IETF Trust" under
  the Trust Legal Provisions. We reproduce the text unmodified, read it at generation time
  only, and compile nothing from it. `tests/test_vendor_snapshots.py` gains the marker
  `IETF Trust` for these; the manifest `license` field spells out both cases.
- **Independent implementations used as oracles** (dev-time only, none is a dependency of
  the package): `hashlib` (OpenSSL 3.0.13: `sm3`, `ripemd160`, `blake2b`, `blake2s`),
  `cryptography` 50.0.1 (RC2, SEED, Camellia, IDEA, SM4; Apache-2.0/BSD) and
  `pycryptodomex` 3.23.0 (RC2, CAST; BSD-2/public domain). Whirlpool and ARIA are in none
  of them; see below.
- **Compiled builds as corroboration** — Botan 3.6.1, OpenSSL, BoringSSL, libtomcrypt and
  mbedTLS archives in `corpus/build/` (`manifest.json` pins refs and hashes). A table
  lifted by symbol from an unstripped build is a *second independent transcription* of the
  standard, which is the X1 rule for DES ("two independent transcriptions must agree").

## Their numbers and failure modes

None of these sources publishes a recall or false-positive rate for byte-table matching, so
none is imported as a threshold. The relevant failure modes are ours and are measured here:

1. **Shared tables.** ARIA's S1 is AES's S-box and its X1 is AES's inverse S-box (found
   by comparison, not assumed); a marker built from either would report ARIA on every AES
   build. They are excluded and the generator asserts the exclusion stays live.
2. **Layout drift.** OpenSSL stores Whirlpool's table as 8-byte rows written twice and in
   big-endian row order; Botan stores one little-endian row per word; OpenSSL stores SEED's
   SS-boxes as 32-bit words and Botan stores the two 8-bit S-boxes. A marker matches one
   layout, so each layout observed in a build is emitted separately and named.
3. **Shared IVs.** BLAKE2b/SHA-512 and BLAKE2s/SHA-256 share initial values (RFC 7693).

## Adopt / reject

- **Adopt:** parse each table from the vendored RFC text; lift the same table from a build
  by symbol where one exists; require byte equality (after the documented layout
  conversion) before emitting; derive every secondary layout arithmetically from the
  parsed table, never type it. ARIA's key constants are checked against the specification's
  own derivation (fractional part of 1/pi). Camellia's Sigma constants are checked against
  the specification's derivation from the square roots of the first primes.
- **Adopt, with a stated limit:** SM3's IV (and any other published constant with no
  arithmetic definition) is parsed from the specification text and then **gated by a full
  SM3 implementation reproducing `hashlib.sm3`** — a wrong word changes every digest.
- **Reject RIPEMD-160 IV marker:** it is MD4's (already the profile's stated reason).
  RIPEMD-160's own constants are the square-root and cube-root words 2^30*sqrt(n),
  2^30*cbrt(n) and are derived in code; they appear in code as immediates, so they belong to
  the N3c instruction tier, not a byte marker.
- **Reject IDEA as a constant:** IDEA has no table (subkeys are rotations of the key); the
  gap is vocabulary, and is fixed there (symbol/identity pipeline), not with a marker.
- **Reject Salsa20-from-sigma:** `"expand 32-byte k"` is ChaCha20's constant as well; no
  byte table or constant separates Salsa20 from ChaCha20. Salsa20 is attributed through the
  symbol vocabulary only.
- **Whirlpool:** the specification is ISO/IEC 10118-3, not in the RFC series, so the
  S-box is lifted from Botan (`WHIRL_S`) and required to equal the S-box rebuilt from the
  spec's three 4-bit mini-boxes; behaviour is gated by a full Whirlpool built from it and
  checked against pinned digests produced by OpenSSL's legacy provider.

## Amendments to the plan

Roadmap W5 lists Twofish q0/q1/MDS, RFC 7919/3526 groups and Falcon tables too; those are
not in this change and are reported as not done. The roadmap's "no constant without a KAT"
is met as: behavioural KAT where an independent implementation exists (RC2, SEED,
Camellia, SM3, BLAKE2, Whirlpool); two-source agreement (spec text vs compiled build)
where none does (ARIA, GOST 28147-89, Streebog, Kuznyechik). The generator states which
level each table reached in the file it writes.

## Outcome (2026-10-02)

Measured with `scripts/reference_recall.py` and `scripts/scorecard.py` on this corpus:

| | before | after |
|---|---|---|
| unstripped reference recall | 483/497 = 97.2% | 487/497 = 98.0% |
| stripped reference recall | 88/99 = 88.9% | 95/99 = 96.0% |
| scorecard identities (vs the re-baseline at `coverage-gaps` head) | - | +10, 0 lost |

OpenSSL stripped gained `aria, camellia, rc2, seed, sm3, whirlpool` (every opt level, both
compilers); BoringSSL stripped gained `rc2`; Botan gained `gost28147` (spelling-aliased in the
scorer: the reference says "GOST 28147-89"), `idea`, `seed`; GnuTLS kuznyechik was already found
once the table was present. 25 layouts are emitted, each seen in at least one corpus build.

Not done, and why:

- **Salsa20 (BoringSSL):** no byte table or constant separates it from ChaCha20 (the sigma
  string is shared). Still a symbol-vocabulary-only identity; a lone `expand 32-byte k` is not
  claimed as Salsa20.
- **IDEA by constant:** IDEA has none; fixed by symbols (`IDEA_*`, `Botan::IDEA`).
- **GOST 28147-89 CryptoPro-A..D and Magma pi' tables:** parsed and checked against the RFC's own
  matrices but present in no corpus build, so not emitted.
- **Streebog A/C tables, Kuznyechik T tables (16-64 KiB):** not attempted; pi' and its inverse
  already identify both.
- **RIPEMD-160 constants:** the derivation is sound (2^30*sqrt/cbrt of 2,3,5,7) but they occur
  as instruction immediates; that is the N3c tier, not a byte table, and was not extended here.
- **SM3 IV has no arithmetic definition.** It is parsed from the draft text and gated by a full
  SM3 against `hashlib`. Whirlpool's 48 mini-box nibbles are typed in the generator and gated by
  equality with five independent compiled copies and by OpenSSL digests.
- **Twofish q0/q1/MDS, RFC 7919/3526 groups, Falcon q = 12289:** roadmap W5 items not in this change.
- `harvest_symbols.py --check` reports the checked-in `symbols_generated.py` stale against the
  current corpus (it gained nettle/aws-lc since it was generated). That predates this work and
  regenerating it rewrites ~4000 unrelated lines, so it was left alone.
