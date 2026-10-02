# 0006 — Identifying algorithms from constants carried in instructions

**Written:** 2026-10-02. **For:** the N3c tier (`native/instruction_constants.py`).
**Extends:** [0001](0001-native-tier-crypto-identification.md), which verified Capstone's
licence and the structural-matching literature but not constant matching on instruction
operands.

## The measured problem

Against the blind reference inventory (`corpus/benchmark/native_reference.json`), the
scanner finds 483/497 (97.2%) of the analyst's certain findings on unstripped builds and
75/99 (75.8%) on stripped ones. **All 24 stripped misses are findings the analyst made from
a constant** — MD5, SHA-1, SHA-224, SHA-384, SHA-512/224, SHA-512/256, Poly1305, SipHash,
RIPEMD-160 and table-driven ciphers. N3 matches a constant only as one contiguous byte
table. Compilers emit hash initial values and round constants as instruction operands, one
word per instruction: the MD5 sine table occurs contiguously in **0 of 52** stripped corpus
archives while all 64 of its words occur in the code (audit, 2026-09-28).

## Prior art, verified

**capa rules (Mandiant, Apache-2.0)** — `vendor/capa-rules/*/MANIFEST.toml` records that
39 of the 51 rules in capa's crypto namespaces are written against instruction mnemonics,
immediate values and basic-block structure. Rules fetched and read for this addendum
(`data-manipulation/hashing/{md5,sha1,sha256}`):

- Scope is **the function** (`scopes: static: function`), not the file.
- Features are `number:` (an immediate operand) and `offset:` (a memory displacement).
  `hash data with MD5` lists `offset: -0x28955B88` because compilers fold MD5's additive
  constants into `lea reg, [reg + reg + disp32]` — a displacement, not an immediate.
- Shared constants are handled by exclusion: the MD5 rule requires the four MD-family
  initial values **and `not: number: 0xC3D2E1F0`** (SHA-1's fifth word). It still cannot
  separate MD5 from MD4 or RIPEMD-128, whose initial values are identical — a limitation
  N3c avoids by attributing MD5 to its 64 sine-table words, which no other algorithm uses.

**YARA `crypto_signatures.yar` (findcrypt's ruleset)** — run against the corpus and the
held-out set in the 2026-09-28 audit. It finds MD5 in stripped x86 code because an x86
immediate is little-endian bytes inside the instruction encoding, so a byte search hits it.
It reported SHA-1's constants as RIPEMD-160 and SHA-2/BLAKE2 initial values as one
ambiguous match: whole-file scope with no attribution of shared words.

**Where's Crypto? (USENIX Sec 2021)** — per 0001, its authors place constant/signature
matching as the cheap, high-precision first stage and structural matching as the expensive
fallback for constant-free primitives. N3c is that first stage; N5 remains the fallback.

**Capstone** — BSD, cleared in 0001; 5.0.6 installed and imported in this environment.

## Design decisions this evidence fixes

1. **Operands, not bytes.** Immediates *and* memory displacements (capa's `offset:`), and
   on Arm the values that are never contiguous bytes: AArch64 `MOVZ/MOVK/MOVN` sequences
   and Arm32 `MOVW/MOVT` pairs reassembled per register, and PC-relative literal-pool loads
   read from the pool. A byte search cannot see these at all.
2. **Function scope.** Function boundaries from unwind tables (`.eh_frame`, PE `.pdata`),
   falling back to one scope per executable section (object files, whose FDE addresses
   need the relocations a stripped archive no longer has).
3. **Attribution by distinguishing words, never by shared ones.** A rule names an
   algorithm only from constants that algorithm alone uses (MD5 sine words, SHA-1's four
   round constants without RIPEMD-160's right-line constants, the distinct SHA-224/384/
   512-t initial values, SHA-512's 64-bit round constants). SHA-512's initial value alone
   names nothing: BLAKE2b uses the same eight words.
4. **Constants are derived, never typed** (X1 Tier 3): each from its normative definition,
   each with a known-answer test against an independent implementation.
5. **A byte prefilter where it is exact.** On x86 every operand value is present as
   little-endian bytes, so a scope that does not contain enough candidate words as bytes
   cannot match and is not disassembled. Arm is always decoded.

## Addendum: function boundaries from unwind tables (2026-10-02)

Added after the fact to close a gap this dossier's own rule exposes: the commit that introduced
`native/functions.py` (163a8bd) shipped with tests but no dossier.

**The problem.** Matching one immediate such as `0x5A827999` is weak evidence; requiring several
inside one function is what makes it meaningful (the way capa scopes its rules, which section
"Prior art, verified" above records from the vendored rules). A stripped binary has no symbol
table to say where functions are.

**Prior art and licences.** No code was imported. The sources are formats, read from their
specifications: the Linux Standard Base / DWARF `.eh_frame` call frame information (the
`DW_EH_PE_*` pointer encodings are in the DWARF standard), and Microsoft's PE/COFF x64 exception
directory (`RUNTIME_FUNCTION`). Both are published specifications, not licensed code.

**What was adopted and rejected.** Adopted: read the unwind metadata the runtime needs, because it
survives `strip` and costs a table walk; fall back to one scope per executable section so that code is
never reported as having no scopes. Rejected: recursive-descent disassembly (architecture-specific,
heuristic, large). Stated limits, from the module docstring: hand-written assembly may lack CFI, x64
Windows leaf functions may lack a `RUNTIME_FUNCTION`, and a relocatable object's FDE `pc_begin` is a
relocation target.

**Coverage.** `tests/_internal/native/test_functions.py` (synthetic layouts and held-out corpus
binaries) and `test_native_gap_fill.py` (every container's architecture detection and the DWARF
encodings the reader must refuse rather than guess). Statement coverage of the two N3c modules is
about 85% (`functions.py`) and 82% (`instruction_constants.py`) before the gap-fill tests; the
remaining uncovered branches are the Arm64 `MOVK`/literal paths, which have no corpus binary and
no hand-built encoder here.
