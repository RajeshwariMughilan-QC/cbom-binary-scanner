# W1b — General symbol attribution, and a broader corpus

**Status:** in progress. **Written:** 2026-10-01. **Dossier:**
[0005](../research/0005-generalizable-symbol-attribution.md). **Extends:** W1 of
[coverage-leadership-roadmap.md](coverage-leadership-roadmap.md).

## Why

W1 made the scanner find 96.8% of a manual inventory on libraries the corpus holds, but
55.3% on a library held out of the harvest. The rules generalise; the scanner does not,
because it only matches names harvested in advance. This plan moves the rules into the
scanner, feeds them a vocabulary compiled from standards and open registries, and widens the
corpus so the seen-library number rises too.

## Architecture

```
vendor/ (CycloneDX, OpenSSL objects, BouncyCastle aliases, Conscrypt, liboqs)
   └─ scripts/generate_vocabulary.py ─► x1/vocabulary_generated.py   (token → algorithm, sourced)
                                              │
native/symbol_rules.py  (rules: corroboration, schemes, constructions, modes; uses vocabulary)
   ├─ scripts/harvest_symbols.py  (build time: corpus names → symbols_generated.py, as in W1)
   └─ native/symbol_table.py ─► native/metadata.py  (scan time: the target's real symbols)

corpus/  (+ Nettle/hogweed, libgcrypt, Crypto++ from Debian; LibreSSL, AWS-LC from Alpine;
          several versions each)
   └─ Debian `symbols` files ─► x1/symbol_versions_generated.py ─► composition (cut-overs,
                                                                     version lower bounds)
```

## Phases

| # | Phase | Gate |
|---|---|---|
| P0 | Sources and licences verified; dossier 0005 | written |
| P1 | Vendor BouncyCastle aliases + liboqs headers; `generate_vocabulary.py` → `vocabulary_generated.py` | `--check` in CI; every entry sourced |
| P2 | `native/symbol_rules.py` in the package, vocabulary-driven; harvest imports it | W1 rule tests pass unchanged; reference recall ≥ 96.8% |
| P3 | `native/symbol_table.py` (ELF/ar/PE/Mach-O names) + scan-time attribution in `metadata.py` | zero hits on the precision set |
| P4 | Validation: held-out recall with scan-time rules | held-out ≥ 80% |
| P5 | Corpus: new libraries and versions, pinned; harvest regenerated | new libraries scanned end to end |
| P6 | Debian `symbols` → first-version tables → cut-overs and version lower bounds | wired into `composition`, tested |

## Progress log

- [x] **P0** (2026-10-01) — sources, versions and licences verified; dossier 0005.
- [x] **P1 — vocabulary** (2026-10-01). Two new vendored sources: `bouncycastle-provider`
  (the release jar's provider map, dumped with the JDK into `registrations.tsv` — 4,581
  registrations across 14 JCA services; `vendor_fetch.py` gained *derived files*, whose
  manifest pins both the input jar's SHA-256 and the output's) and `liboqs` (`kem.h`,
  `sig.h`: 282 identifiers). `scripts/generate_vocabulary.py` compiles
  `x1/vocabulary_generated.py`: **376 tokens over 367 algorithms**, every row recording its
  sources and how it was tied to an algorithm — 51 `profile`, 20 `oid` (BouncyCastle and
  OpenSSL OIDs joined to the name the scanner already reports for that OID, e.g.
  `GOST28147` → `gost89`), 147 `cyclonedx` (exact pattern heads, every alternation group
  expanded), 11 `alias` (`ARCFOUR` → `rc4`), 147 `standalone` (Threefish, DSTU 7564/7624,
  HQC, BIKE, FrodoKEM, Classic McEliece, MAYO, …). Three guards, each from a defect seen in
  the first run: composites are not vocabulary (`aescmac`, `desedemac64`); an alias that
  prefixes other algorithms is dropped (BouncyCastle's `SHA` → SHA-1 would have claimed
  every `sha`); and resemblance is never evidence — CycloneDX matching is exact, after a
  prefix rule made `desede` (3DES) into DES. `--check` joins the `generated` gate;
  `tests/scripts/test_vocabulary.py` pins all of the above.
- [x] **P2 — rules in the package** (2026-10-01). The attribution rules moved, unedited,
  from `scripts/harvest_symbols.py` into `native/symbol_rules.py`; the harvest script now
  imports them (and binds the names `evaluate.py`/`validate_attribution.py` read through it),
  so build-time harvest and scan-time attribution are one implementation. The rules read
  `vocabulary_generated.py`: W1's 120 validated tokens keep their measured names, and 313
  vocabulary tokens add the algorithms they never named. A new vocabulary word with no digit
  (`rabbit`, `tea`, `composite`) is attributed only beside an operation word, as `safer`
  and `eax` already were; KEM operations (`keypair`, `encaps`, `decaps`) joined the
  corroborating words. Three interactions found by the reference run and fixed — each a new
  token more specific than a W1 rule expected: `chacha20` outranking `chacha` (the AEAD
  composition now accepts either), `desede` outranking `des` (now routed to 3DES with its
  mode: `EVP_des_ede3_cbc` → `3des-cbc`), and `shake256` reported as itself (the reference
  normalization now counts a SHAKE length as SHAKE, as it already did SHA3-256 as SHA-3).
  Harvest regenerated: 8,220 markers. **Reference recall unchanged at 96.8% / 75.8%;**
  suite 2,152 passed, coverage 90.64%. `tests/_internal/native/test_symbol_rules.py` added.
- [x] **P3 — scan-time attribution** (2026-10-01). `native/symbol_table.py` reads only
  structured tables: an `ar` archive's index *and* every member's `.symtab` (statics are
  real code names — OpenSSL 8,075 → 14,537 names, 0.07 s), ELF `.symtab` + `.dynsym`, PE
  export and import names, Mach-O imports (LIEF). `metadata.py` runs the rules over them for
  algorithms the exact table did not already name — a name it attributed is never counted
  again, since one fact read twice would pass for corroboration. Two defects fixed in the
  same file: evidence is now **one record per (algorithm, channel)** with the first symbol
  and a count (OpenSSL: 1,724 records for 136 algorithms → 136), and symbol hits no longer
  carry the hard-coded operation "asymmetric key operation" (now "symbol reference").
  The precision set found five false attributions on first run, each fixed at its cause:
  `BCryptEncrypt` → bcrypt (CNG's namespace, now never an algorithm),
  `SHELL32_VerifySaferTrust` → SAFER (`sign`/`verify` now corroborate signature schemes
  only), `PssCaptureSnapshot` → RSA-PSS (`pss`/`oaep` need RSA/PKCS context or a qualified
  C++ class), `arc4random` → RC4 (a platform-defined CSPRNG; now `csprng`), and Go's
  runtime `internal/chacha8rand` → ChaCha20 (Go names are left to the curated Go mapping;
  GCC clone suffixes such as `.isra.0` are trimmed instead). After the fixes: no rule
  attributions on notepad, cmd, certutil, shell32, kernel32, bash, python312.dll, git,
  libstdc++ or `gofmt`; ntdll yields MD4 and MD5, which it genuinely exports (`MD5Init`).
  **Reference recall 483/497 = 97.2% (from 96.8%), stripped 75.8%;** suite 2,167 passed,
  coverage 90.49%. `tests/_internal/native/test_symbol_table.py` pins every case above.
- [x] **P4 — validation** (2026-10-01). `scripts/validate_harvest.py` now swaps the table
  for *both* consumers (the exact matcher and scan-time attribution, which skips names the
  table covers). Leave-one-library-out, unstripped:

  | | W1 (harvest only) | W1b (harvest + scan-time rules) |
  |---|---|---|
  | All 9 libraries, full table | 426/438 = 97.3% | 428/438 = 97.7% |
  | All 9 libraries, **held out** | 242/438 = **55.3%** | 428/438 = **97.7%** |

  **Gate (held-out ≥ 80%) met.** Because held-out equalled full for every library, the
  measurement itself was checked: holding a library out removes its harvested markers (281
  for wolfSSL, 514 for LibTomCrypt), and switching scan-time rules *off* in that state drops
  held-out recall back to 12/28 and 23/62 — the W1 behaviour — while switching them *on*
  restores 28/28 and 62/62. The equality is therefore the rules recovering, from a
  library's own symbol table, everything the harvest used to supply; the harvest's remaining
  value is name matching in binaries whose symbol tables are gone (stripped builds,
  statically linked consumers), which is W5's ground.
