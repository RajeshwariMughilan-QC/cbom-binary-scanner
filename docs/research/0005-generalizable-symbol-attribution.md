# 0005 — Generalizable symbol attribution, and growing the corpus

**Date:** 2026-10-01. **Gates:** W1b of `docs/plans/coverage-leadership-roadmap.md`, and its
corpus-growth companion (plan: `docs/plans/w1b-general-attribution.md`).

## The question

W1 lifted native reference recall to 96.8% by harvesting symbol names from corpus builds.
Its own leave-one-library-out check (`scripts/validate_harvest.py`) measured what that buys
on a library the corpus does *not* contain: **55.3%**. The attribution rules generalise; the
scanner does not, because it only matches names harvested in advance. Two questions:
can the rules run at scan time over a target's real symbol table, and where should their
vocabulary come from, if not a hand-typed list?

## Prior art, and what transfers

- **Name-based rule systems.** capa (Mandiant, Apache-2.0) attributes capabilities from API
  names with hand-written rules; PQCA sonar-cryptography and GitHub CodeQL (MIT) model crypto
  APIs per library. All three are *rules over observed names*, which is the shape adopted
  here — but each authors its vocabulary by hand per API. No published recall figure for
  binary symbol attribution was found for any of them in this session; none is claimed.
- **Signature systems** (IDA FLIRT, Ghidra FunctionID) recognise *code*, not names, and are
  the route for stripped static code — out of scope here, recorded in the roadmap.
- **Version systems** (cve-bin-tool — GPL-3.0, excluded; Syft binary classifiers —
  Apache-2.0) key on version strings. Debian `symbols` files give a stronger, independent
  signal: per symbol, the first package version that exported it.

## Vocabulary sources (licences read from the actual files)

| Source | What it contributes | Licence | Verified |
|---|---|---|---|
| CycloneDX `cryptography-defs.json` (vendored) | 98 families, **162 variant name patterns** with parameter slots (`RSA-OAEP[-{hashAlgorithm}]…`) | Apache-2.0 | vendored 2026-09-09 |
| OpenSSL `objects.txt` (vendored) | 1,348 short/long names (`camellia-128-cbc`, `id-aes256-GCM`) | Apache-2.0 | vendored |
| BouncyCastle `bcprov-jdk18on` 1.86 (Maven Central) | every JCA algorithm name and `Alg.Alias.*` alias the provider registers, read from class-file constant pools | MIT (`LICENSE.html`) | 2026-09-30 |
| Conscrypt `OpenSSLProvider.java` (vendored) | JCA standard names as Android registers them | Apache-2.0 | vendored |
| liboqs `src/kem/kem.h`, `src/sig/sig.h` | 41 KEM and 236 signature algorithm identifiers (`OQS_KEM_alg_ml_kem_768 "ML-KEM-768"`) | MIT (`LICENSE.txt`) | 2026-09-30 |

Excluded: the Oracle JCA Standard Names document (Oracle copyright, not an open licence) —
Conscrypt and BouncyCastle together cover the same names under open licences.

## Corpus sources

| Library | Source | Versions available (2026-10-01) |
|---|---|---|
| Nettle / hogweed | Debian pool | 3.7.3, 3.8.1, 3.10.1, 3.10.2 |
| libgcrypt | Debian pool | 1.8.7, 1.10.1, 1.11.0, 1.12.3, 1.12.4 |
| Crypto++ | Debian pool | 8.4.0, 8.7.0, 8.9.0 |
| LibreSSL | Alpine edge/community (Debian does not package it) | 4.3.2 |
| AWS-LC | Alpine edge/community | 5.10.0 |

Packages are corpus inputs (gitignored `corpus/build/`), pinned by SHA-256, never vendored.
Debian `symbols` control files ship inside each `.deb`'s `control.tar`; only facts derived
from them (symbol name, first version) enter generated tables — the same conservative
answer the roadmap gave for GnuTLS/NSS symbol lists.

## Adopt / reject

- **Adopt** scan-time attribution, restricted to *structured symbol tables* (ELF `.symtab` /
  `.dynsym`, `ar` member symbol tables, PE export/import names, Mach-O symbols). Never raw
  strings: string matching is what produced every false positive W1 found.
- **Adopt** a generated vocabulary (token → canonical algorithm, with per-entry provenance)
  compiled from the five sources above, replacing the hand-typed `_W1_TOKENS`/`_TOKEN_REF`.
  Hand-written *rules* (corroboration, constructions, schemes) stay, since no source encodes
  them — but their vocabulary does not.
- **Adopt** one rules module inside the package, imported by the harvest script, so the
  build-time harvest and the scan-time attribution cannot drift.
- **Reject** applying rules to every identifier-shaped string (precision), and vendoring
  any copyleft symbol list.

## Gates

Held-out (leave-one-library-out) recall ≥ 80% on unstripped builds; zero attributions on
the non-crypto precision set (notepad, cmd, certutil, shell32, bash, python312.dll, git,
libstdc++, both `gofmt` builds); full reference recall not below W1's 96.8%.
