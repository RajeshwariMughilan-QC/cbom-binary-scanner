# Localization-first native tiers — L1/L2/L3, then N4, N1, N5

**Status:** L1, L2, L3 built and Phase M measured; D1–D6 and D14 fixed. **Written:** 2026-09-26.
**Supersedes the framing of** `docs/plans/native-tiers-n1-n4-n5-n6.md` (which stands for
its licence findings and its N5/N6 gates; its *ordering* is replaced here).
**Grounded in:** `docs/research/0001-native-tier-crypto-identification.md` (prior art and
licences), `0002`/`0003` (Go, already shipped), `0004` (attribution validation).

## The reframing, and why the old plan had it backwards

The old plan justified N1 as the thing that feeds N5 and N6, and then had to argue that
N5's family-level guesses were worth the cost. That argument was weak, and the earlier
recommendation was to build none of it.

That analysis measured the wrong thing. The objective is not "does this artifact contain
cryptography" — the scanner already answers that well. It is **where is it, so it can be
migrated**. Measured on 2026-09-26:

| Artifact | Evidence records | `location.offset` | `location.function` |
|---|--:|--:|--:|
| `docker.exe` | 20,283 | 100% | **0.1%** |
| `corpus/build/openssl/gcc-O2/libcrypto.a` | 2,187 | 97.3% | **0.0%** |

`libcrypto.a` yields **131 assets, none of them locatable beyond a byte offset**. Every
one says "this algorithm is somewhere in this 8 MB archive". Nobody can migrate from that.

So N1's real product is not P-code for N5. **N1's real product is localization**, and it
makes every finding the scanner already produces actionable. That justification stands on
its own and needs neither N5 nor N6.

And once localization is the goal, most of it does not need a disassembler at all.

## The insight that reorders everything

Three cheaper mechanisms sit between "byte offset" and "Ghidra", and the corpus is full of
artifacts where they work:

1. **Section headers** map file offset ↔ virtual address, and say whether a hit is in
   `.rodata`, `.text` or `.data`. `native/elf.py` already walks section headers — it just
   discards `sh_addr`.
2. **Symbol tables** map address → function name. Static archives carry `.symtab`, and
   `native/ar_archive.py` already parses it — it keeps only `names` and discards
   `st_value`/`st_shndx`.
3. **Relocations** say which code references which datum. In `.o`/`.a` members this is
   exact and needs no disassembly: `.rela.text` entries point from a code offset to a
   symbol or section+addend. That is how you learn `AES_encrypt` is the function that uses
   the S-box at `0x4a12c0`.

None of these is a heuristic. All three are exact facts the container format states.
Ghidra is only needed for what is left: stripped, dynamically-linked, relocation-free
binaries.

```
L1 sections      ──> offset ↔ address, section attribution      (exact)
L2 symbols       ──> address → function name                     (exact, unstripped)
L3 relocations   ──> constant → the function that references it  (exact, .a/.o)
        │
        │  measure the residue: what is still unlocated?
        v
N1 Ghidra        ──> function boundaries for stripped dynamic binaries only
```

**The measurement between L3 and N1 is the gate**, and it may well shrink N1 to an
optional enrichment step — which is exactly the open question the old plan raised about
making a JVM a deployment dependency.

---

# Part 1 — Every open defect

Compiled from this session's work. Ranked by what it costs the product.

## Correctness defects

| # | Defect | Evidence | Severity |
|---|---|---|---|
| D1 | **`EVP_pkey_ml_dsa_44/65/87` attributed to classical `dsa`.** `_ALGORITHM_TOKENS` is hand-ordered and `algorithm_of` returns the first match; `dsa` is index 23, `ml_dsa` is 38. A post-quantum signature reported as the quantum-vulnerable algorithm it replaces. | dossier 0004; `validate_attribution.py --check` fails | **Critical** — inverts a migration decision |
| D2 | **Every HKDF symbol attributed to its hash** (24/24). `crypto_kdf_hkdf_sha256_extract` → `sha256`. The `hkdf` profile can never gain a symbol; `sha-256` is offered ten HKDF functions as evidence. Generally 65/949 (6.8%) attributions are decided by list position. | dossier 0004 | High |
| D3 | **`seed` matches random seeds, not the SEED cipher.** 29 attributions, visibly wrong ones include `EVP_PKEY_get_private_seed` and `MLDSA44_private_key_from_seed`. | dossier 0004 | High |
| D4 | **Prefix rule hides most of each library's crypto API** — 1,149 excluded in openssl, 383 in boringssl, including `AES_cbc_encrypt`, `AES_CMAC` and BoringSSL's entire `MLDSA*_`/`MLKEM*_` surface. | dossier 0004 | High |

## Schema and architecture gaps

| # | Gap | Detail | Severity |
|---|---|---|---|
| D5 | **No way to express an absence claim.** `tlsmlkem=0` — post-quantum key exchange switched *off* — is the most on-target PQC finding available, and every `Hypothesis` variant asserts presence. Emitting `SpecificAlgorithm("ml-kem")` would report the opposite of the truth. | dossier 0003 | High |
| D6 | **`ProtocolConfig` collapses on `protocol_type` alone.** `collapse.py` keys assets on `hypothesis_name`, which for a protocol is just `"tls"`, so every TLS config record in a scan merges into one asset and keeps only the first hypothesis. Correct for M4's original use, wrong for build-policy findings. | dossier 0003 | High |
| D7 | **`location.function` is unset on 99.9% of findings.** The subject of this plan. | measured above | **Critical** for the objective |
| ~~D14~~ | **Fixed.** A measured width floor (`_MIN_FINGERPRINT_BYTES = 16`) in `bignum_scanner.py`. OpenSSL 3.3.2 went from 6 false PQC assets to none; BoringSSL and `docker.exe` keep their real ML-KEM/ML-DSA, which come from the NTT zeta tables and Go `pclntab`. `x448` also vanished from `docker.exe` — it had only ever matched on the 2-byte `a24`, and Go's stdlib has no X448. Evidence volume on `docker.exe` fell 20,283 → 73. The corpus test that *required* the false PQC hits was rewritten; its premise confused "these bytes occur" with "this algorithm is present". Original diagnosis: | **was Critical** |
| D14 (detail) | **N3b reported post-quantum algorithms in a library that has none.** `ml-kem-512/768/1024` and `ml-dsa-44/65/87` are all emitted for `openssl-3.3.2`, which contains **zero** ML-KEM/ML-DSA/Kyber symbols (they landed in 3.5). Cause: the profiles scan for the modulus `q` as a bare big-endian integer — **2 bytes** for ML-KEM (`3329`) and **3 bytes** for ML-DSA (`8380417`). A 2-byte pattern occurs by chance thousands of times in an 8 MB file, and one match landed inside `sha1_multi_block_avx2`, hand-written SHA-1 assembly. Worse, `q` is *identical* across all three parameter sets of each scheme, so it can never discriminate 512 from 1024 — exactly the correction `docs/x1-knowledge-base.md` already applied to the NTT zeta tables ("byte-identical across a whole scheme … hangs off family profiles rather than the sized ones") and never applied to `q`. **Found by L3**: before localization these read as six legitimate PQC assets. | **Critical** — false PQC in output |
| D8 | **`N4_HEURISTIC` is a member of `SpecificAlgorithmTier`.** It is structurally incapable of naming an algorithm and belongs in `FamilyOnlyTier`, where the restriction is a compile-time fact the way `N5_STRUCTURAL`'s is. | `evidence.py:269` | Medium — latent, no producer yet |

## Coverage gaps, honestly reported rather than silent

| # | Gap | Detail |
|---|---|---|
| D9 | **Four corpus libraries never built** — botan, gnutls, libtomcrypt, nss have recipes but zero archives. Blocks the literal Phase C held-out gate *and* M5 breadth. Needs Docker. |
| D10 | **Go `buildinfo` pre-1.18 pointer encoding** unsupported — needs address→offset mapping, which **L1 provides**. Cheap once L1 lands. |
| D11 | **Go `pclntab` go1.2 format** (Go ≤ 1.15) unsupported. Reported, not silent. Low value. |
| D12 | **Go `moduledata`/type recovery** not attempted. |
| D13 | **M5 breadth** — 9 libraries fingerprinted, 5 never started (LibreSSL, AWS-LC, libgcrypt, Crypto++, nettle). Two are OpenSSL forks, so the BoringSSL discriminator work is the precedent. |

## Blocked, with measured causes — do not re-attempt

| Item | Cause |
|---|---|
| **N6 behavioural emulation** | BinCrypto is **CC-BY-NC-SA-4.0** (verified against `LICENSE.txt`) — non-commercial, unusable. Technique reimplementable, but that is an OOPSLA paper from scratch, plus 300+ GB RAM on obfuscated inputs. |
| Library capability table | Provider-delivered algorithms have no exported symbol to date-stamp. |
| The rest of capa | Needs N4. |

## Loose end

`hooks_generated.py` was regenerated during diagnosis (one line, a vendor snapshot date
rolling to `2026-09-26`). Revert if it collides with the other session's work.

---

# Part 2 — The phases

Each phase ends in something migration-actionable, and each is defensible if the plan stops
after it.

## Phase L1 — Address space mapping

**Goal:** every finding carries a virtual address and the section it lives in.

Extend `native/elf.py` to retain `sh_addr`/`sh_flags` and expose an offset↔address map;
same for PE (`pe_imports.py` already walks the section table) and Mach-O (LIEF gives it
directly). Populate `Location.address`, and record the section name.

**Why it matters on its own:** "the AES S-box is at `.rodata+0x12c0` (`0x4a12c0`)" is
already more actionable than a file offset, and it distinguishes a constant sitting in
read-only data from one in a writable section — which is a different security statement.

**It also unblocks D10** at near-zero extra cost: Go's pre-1.18 `buildinfo` stores virtual
addresses, and L1 is exactly the address→offset map needed to follow them.

**Gate:** every existing N3/N3b hit on an ELF/PE/Mach-O target gains an address; a
container whose headers do not permit the mapping says so rather than guessing.
**Size:** small. **Risk:** low.

## Phase L2 — Symbol-table localization

**Goal:** `location.function` on every finding in an unstripped target.

`ar_archive.py` already parses `.symtab`; extend it to keep `st_value`, `st_size` and
`st_shndx`, and build the same sorted address→name index `go_pclntab.build_function_index`
already provides for Go — the bisect and the boundary handling are the same problem and
the Go implementation is the precedent to copy.

**Why it matters:** this is what turns `libcrypto.a`'s 131 unlocatable assets into located
ones, with no disassembler. The corpus is static archives; this is the corpus.

**Gate:** measured share of findings that gain a function name, per artifact class,
reported against the Phase 7 scorecard. A symbol table that is absent is a coverage flag,
not silence.
**Size:** small-medium. **Risk:** low.

## Phase L3 — Relocation cross-references

**Goal:** name the function that *uses* a constant, not merely the one nearest to it.

A constant in `.rodata` is not inside any function, so L2 alone cannot attribute it —
nearest-symbol would be a guess, and a confidently wrong function name is worse than none.
Relocations answer it exactly: parse `.rela.text`/`.rel.text` in archive members, resolve
each entry's target to a symbol or section+addend, and invert the mapping.

**Why it matters:** this is the actual migration answer for the whole N3/N3b tier, which is
20,214 of `docker.exe`'s 20,283 records. "AES S-box referenced by `AES_encrypt`" is a
ticket; "AES S-box at offset 0x…" is not.

**Gate:** on a corpus archive with known structure, the resolved xref must match the symbol
the compiler actually emitted — checkable against `readelf -r` output for the same member.
Constants with no relocation referencing them are reported as unreferenced, which is itself
a finding: **a constant nothing points at may be dead data**, and dead data should not
generate a migration ticket.
**Size:** medium. **Risk:** medium — relocation types are architecture-specific; scope to
x86-64 and AArch64 first and say so.

## Phase M — Measure the residue, then decide on Ghidra — **DONE, and it answers the open question**

Measured across the whole corpus with `scripts/localization_report.py`:

| Artifact class | Artifacts | Findings | Placed (L1) | Named (L2) | Xref (L3) |
|---|--:|--:|--:|--:|--:|
| ELF archive, **unstripped** | 52 | 6,517 | 80.8% | **75.0%** | 26.3% |
| ELF archive, **stripped** | 52 | 5,605 | 93.6% | **0.0%** | 0.0% |
| ALL | 105 | 12,123 | 86.7% | 40.3% | 14.1% |

**The residue is exactly one thing: stripped binaries.** Where a symbol table
survives, L2 names three findings in four and needs no disassembler. Where it
does not, nothing cheaper exists — there is no symbol table to read and no
relocation to invert — and the named rate is a flat zero.

So N1's mandate is not "the deep tier that feeds N5". It is **a recovery path
for stripped artifacts**, and nothing else. That settles the open question the
earlier plan raised about making a JVM a deployment dependency: Ghidra would
only ever be invoked on stripped targets, which makes it an opt-in enrichment
step by construction rather than a default-path cost. An *unstripped* artifact
reaching N1 would be a bug in L2/L3, not a justified invocation.

**Caveat on coverage.** The corpus is ELF static archives. PE was measured
separately on `docker.exe` (99.4% placed, function names only from Go
`pclntab`) and Mach-O not at all — L2 reads ELF `.symtab` only, so PE exports
and Mach-O symbol tables are an open gap, and a cheaper route may well exist
there before any disassembler is warranted.

### Original framing, retained

**Not a build phase. A measurement, and the gate for everything after it.**

After L1–L3, report per artifact class: what fraction of findings are localized, and what
is left. The residue is stripped, dynamically-linked, relocation-free binaries.

**If L1–L3 localize most of the corpus, N1 shrinks from "a tier" to "an optional
enrichment step for stripped targets" — which answers the old plan's open question about
making a JVM a deployment dependency.** Do not start N1 before this number exists.

## Phase N4a — Firmware/embedded classifier

**Goal:** the safeguard N4b cannot ship without.

Adopt the published four-type taxonomy (Helmke et al., NDSS 2025): Type-0 desktop/server,
Type-I retrofitted general-purpose (stripped Linux + BusyBox — routers, Android), Type-II
special-purpose (VxWorks), Type-III bare-metal. N4b runs on Type-0/I, is suppressed on
Type-II/III. Signals: ELF machine type, absent dynamic loader segment, static linking,
missing libc imports, `.text`-dominated layout with no `.dynamic`, and `containment_chain`
provenance.

Type-I is why a boolean will not do: an OpenWRT binary is ARM and stripped but still has
libc and a dynamic loader.

**Gate:** classification reported as a `CoverageFlag`, never silently applied; every corpus
artifact classified and hand-checked into a truth table. Ambiguous classifies as embedded.
**Size:** small-medium. **Risk:** low.

## Phase N4b — Wide-multiply / bignum code detection

**Goal:** find asymmetric crypto *code* where no constant identifies it.

Deliberately **not** the general bit-manipulation heuristic. That one is symmetric-leaning
and carries the documented false-positive history — Where's Crypto (USENIX Sec 2021):
"highly prone to false positives, especially on embedded systems where heavy bitwise
arithmetic is typically present as part of memory-mapped register operations". Instead,
Capstone linear sweep scoring **wide-multiply sequences and carry chains**
(`MUL`/`UMULH`/`MULX`/`ADC`) inside detected loops — the signature of multi-precision
modular arithmetic, i.e. RSA, DH and ECC.

**Why this one and not the other:** it targets the migration-relevant half, it complements
N3b exactly (N3b finds bignum *constants*, this finds bignum *code* where they are computed
or absent), and device-driver register code is bitwise-heavy but is **not**
wide-multiply-in-a-loop heavy, so the documented false-positive mode largely does not apply.

Emits candidate regions at family level only. **Move `N4_HEURISTIC` from
`SpecificAlgorithmTier` to `FamilyOnlyTier` (D8)** so the restriction is a compile-time
fact.

**Threshold provenance:** the canonical 55% bitwise figure (Gröbert, RAID 2011) was
measured over a *dynamic instruction trace*, not a static sweep, and does not transfer.
Score per detected loop body and derive our own threshold on the corpus, with the
derivation written down. No unexplained constant in the source.

**Gate:** known-crypto regions score above threshold; the flagged fraction of a Type-0
binary is reported. **Kill criterion: if it flags more than ~25% of a general-purpose
binary's code it is not a selector and the plan stops here.**
**Size:** medium. **Risk:** medium.

## Phase N1 — Ghidra, scoped by Phase M

**Goal:** function boundaries and CFG for the residue L1–L3 cannot reach.

`analyzeHeadless` (Apache-2.0) as a **bounded subprocess** under the M6 orchestrator, which
already implements CPU/memory/process limits and kill-tree. Never on the default per-file
path. Carries the architecture doc's disassembly-confidence flag.

**Gate:** a hostile-input timeout test proving the *external* kill works when Ghidra's own
`-analysisTimeoutPerFile` does not — the documented gap and the reason the subprocess bound
is mandatory. Throughput measured per artifact class.
**Size:** large. **Risk:** high, mitigated by never being a default path and by Phase M
having already bounded its scope.

## Phase N5 — Structural matching, reframed

**Goal changed.** Not "guess a family for an unknown region" — that was the weak case.
Instead: **confirm that a constant we already identified is actually used by code with the
matching structure.** An AES S-box in `.rodata` with an SPN-shaped round function
referencing it is live AES; the same S-box with nothing referencing it is dead data in a
statically-linked blob, and should not generate a migration ticket.

That is a liveness answer, and liveness is a migration question.

**Gate, from published results** (Where's Crypto, USENIX Sec 2021): CAST, SM4, SEED and
Camellia must each yield a *Feistel family* claim — those are correct, they are Feistel
ciphers, and it is signature matching, not structural matching, that mistakes them for AES.
The AES key schedule must **not** be reported as a cipher (the paper's own false positive).
RC2, SHA-512 and Twofish are expected misses. **Write no stream-cipher signature** — the
paper: "identifying instances of XOR results in an overwhelming number of false positives."
Cost anchor: 39m47s for a 1.7 MB `libcrypto.so.1.1` on a Ryzen 3600.
**Size:** large. **Risk:** high. Only after N1, and only if Phase M says N1 was worth it.

## Phase N6 — Dead

BinCrypto is CC-BY-NC-SA-4.0. Revisit only on relicensing or a permissive reimplementation.

## Sequencing

```
L1 -> L2 -> L3 -> [MEASURE] -> N4a -> N4b -> [KILL GATE] -> N1 -> N5
                      |                           |
                      +-- may shrink N1 to        +-- stop here if the
                          optional enrichment         candidate rate is poor
```

D1–D4 (the attribution defects) are independent of all of this and should be fixed first —
they are live correctness bugs, and D1 inverts a PQC migration decision.

## Open questions for the owner

1. **D5/D6 — the absence-claim gap.** Needs either a negative hypothesis variant or a finer
   `hypothesis_name` for `ProtocolConfig`. A schema decision, not a producer decision.
2. **D1/D2 — attribution semantics.** "Most specific token" or "return the set and compose"?
   The second is better and the schema already has `composite_with`.
3. **Does Phase M's number justify Ghidra at all**, or is N1 an offline enrichment step?
