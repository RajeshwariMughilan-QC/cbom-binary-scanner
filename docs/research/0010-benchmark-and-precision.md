# 0010 — A frozen benchmark, and the precision work it exposes

**Date:** 2026-10-03. **Gates:** W0 and W7 of
[coverage-leadership-roadmap.md](../plans/coverage-leadership-roadmap.md).

## The question

The roadmap's §1 numbers (40 inputs, 709 analyst-certain native algorithms, 41% recall) were
measured once and never committed: neither the 40 inputs nor the managed/config half of the
analyst's ground truth is in the repository. Only `corpus/benchmark/native_reference.json`
(18 native artifacts, blind, 2026-09-30) survived. What can be frozen reproducibly, and how
should "junk" and "false attribution" be defined so the numbers cannot be gamed?

## Prior art

- **Ground-truth design in crypto identification.** Gröbert, Willems and Holz (RAID 2011,
  "Automated Identification of Cryptographic Primitives in Binary Programs") and Calvet,
  Fernandez and Marion (CCS 2012, "Aligot") evaluate on programs whose crypto is known from
  source; Meijer, Moonsamy and Wetzels (USENIX Security 2021, "Where's Crypto?") evaluate on
  libraries with a known implementation inventory. All three score against a source-derived
  inventory, which is what `fixture_reference.json` is. None publishes a junk-name metric;
  their precision notion is "false positive primitive", which ours generalises. Their
  numbers are not reproduced here (different inputs, dynamic analysis); none is claimed.
- **Version identification.** Syft's binary classifiers (Apache-2.0) and cve-bin-tool
  (GPL-3.0, excluded) key on version *strings*; on Windows the authoritative carrier is the
  `VS_VERSIONINFO` resource (Microsoft Learn, "VS_VERSIONINFO structure" and
  "VS_FIXEDFILEINFO structure"), which a linker places in `RT_VERSION` (type 16). It is a
  documented binary format, so the parser is written from the structure definitions; no
  data is imported.

## Licences

Nothing is vendored by this dossier. Inputs are fetched by pinned SHA-256 into the
gitignored `corpus/build/` (Debian/Ubuntu/Alpine packages, go.dev tarballs) or built from
pinned refs; their licences govern redistribution, which never happens.

## Decisions

- **Adopt** three input classes: gcc -O2 source builds of six libraries (unstripped +
  stripped), 19 pinned distribution packages plus two Go toolchains, and 18 checked-in
  managed/config/keystore fixtures — 51 inputs, rebuilt by `corpus/benchmark/rebuild_inputs.py`
  with every SHA-256 recorded in `inputs.json`. One pinned NSS package had left Debian's live
  pool; the fetcher now falls back to snapshot.debian.org, still verified by the same pin.
- **Adopt** two ground-truth files, labelled by provenance: the blind native reference
  (unchanged) and `fixture_reference.json`, written from each fixture's own source with line
  numbers — *not blind*, and saying so. Only `certain` counts; a key size or curve in the
  truth must be carried by the finding (RSA-1024 ≠ RSA-4096).
- **Junk name** = an emitted algorithm name that has no classifier verdict and is not in any
  vendored vocabulary (CycloneDX names/families, OpenSSL `objects.txt` short and long names,
  BouncyCastle, liboqs, std-curves, scan profiles) even after stripping a key size and mode,
  nor in the input's own truth. This is deliberately vocabulary-relative: W2 shrinks it by
  giving real names a sourced verdict, never by widening the allow-list by hand.
- **False attribution** = a resolved library fingerprint naming a library other than the
  input's, or a version other than the pinned one.
- **Reject** reproducing the §1 percentages: the inputs are gone. The roadmap's 41% and the
  new 98% are different measurements of different inputs and must not be compared.

## W7 findings from the frozen run

- No `unrecognizedFormat` on any keystore or certificate any more (fixed earlier). The live
  analogue is `certParseFailed` on standalone PEM/DER **key** files — a key is not a failed
  certificate — and a bare DER key yields nothing at all.
- False attributions: `BoringSSL` on AWS-LC and LibreSSL, `Nettle` on GnuTLS (GnuTLS imports
  Nettle; it does not contain it).
- Go 1.15 pclntab: 26/28 already; nothing to do.
- No PE input in the benchmark carries a version heuristic problem, so VERSIONINFO is
  validated on locally present real DLLs (Python's and Git's OpenSSL/Nettle builds), with
  tests that skip where those files are absent.

## W7 outcome (2026-10-03)

- OID names no other tier corroborates in the same file (after case, punctuation and an
  embedded key size are dropped) become `finding_type = compiledInTable` records: kept in
  `evidence`, listed in a `compiledInOidTable` coverage record, never assets. 111 such names
  on unstripped builds, 88 on stripped.
- That exposed three analyst-certain algorithms the scanner had only "found" through the OID
  table on stripped OpenSSL: SHA-224, SHA-512/224, SHA-512/256. Their IVs *are* in the binary
  as little-endian word tables (the layout in every corpus build carrying them), so they got
  profiles: IVs derived in `x1/derivations.py`, known-answer checked by running SHA-2 from
  those IVs over the empty message against `hashlib`. Recall unchanged (95/99 stripped).
- False attributions 3 → 0: a symbol-only fingerprint whose every matched symbol is an
  import is dropped (GnuTLS→Nettle); an unversioned BoringSSL match next to a bannered AWS-LC
  or LibreSSL is withdrawn (both inherited the EVP_AEAD API).
- PE `VERSIONINFO` parsed (`native/pe_version.py`); a library the resource names takes its
  `ProductVersion` (`source = pe_versioninfo`); for other bare-version libraries in the same
  image the guessed version is withdrawn rather than kept.
- Standalone PEM/DER key files no longer raise `certParseFailed`; bare DER keys are reported.
- Not done: no benchmark input is a PE crypto DLL, so VERSIONINFO is validated only on the
  local Python/Git OpenSSL DLLs (tests skip elsewhere).
