# Native binary analysis tiers (Phase 3: N2 + N3)

Covers the two highest-precision, lowest-cost native tiers from architecture doc §7.
Source: `src/cbom_binary_scanner/_internal/native/` and `_internal/dispatch/pe_structure.py`
(shared PE header parsing with Phase 2's `pe.py`).

## N2 — Metadata

Real structural parsing, not heuristics: `elf.py` reads ELF32/ELF64 section headers to find
`.dynamic` (DT_NEEDED → linked libraries) and `.dynsym` (undefined symbols → imported
functions), in both endiannesses. `pe_imports.py` walks the PE import directory the same
way `pe.py` walks the CLR directory (via the shared `pe_structure.py`), producing linked
DLL names and imported function names.

**Hardware crypto instruction detection (`hardware.py`) matches both legacy and
VEX-encoded forms.** This was not obvious going in: `gcc -maes -mpclmul` on an AVX-capable
target — which is exactly what Phase 0's corpus is built with — emits the *VEX-encoded*
instruction forms (`vaeskeygenassist`, a 3-byte `0xC4` prefix), not the legacy `66 0F 3A`
encoding. A legacy-only matcher silently found nothing against the real corpus artifact;
disassembling it with `objdump` caught the gap before it shipped. Both forms are now
matched and both are tested against the real `libsodium.a` corpus artifact (skipped, not
failed, when the corpus hasn't been built locally).

**API marker matching (`api_markers.py`)** is a flat, literal table of exact symbol/string
names (Windows CNG, Apple CommonCrypto, OpenSSL EVP, PKCS#11, and the bignum/modexp
markers the handoff doc calls "near-unambiguous" for asymmetric crypto, §7.4) — a starter
set, not an exhaustive API surface.

**The orchestrator (`metadata.py`) only promotes a marker to a specific-algorithm
`EvidenceRecord` when the evidence honestly supports naming one algorithm.**
`RSA_generate_key_ex` does; `BN_mod_exp` doesn't (RSA and DH both use modular
exponentiation) — that case is named `"RSA or DH (unspecified — modexp API only)"` rather
than guessed or silently dropped, which is the same "refuse to over-specify" principle
Tier N5 enforces at the type level, just expressed here as honest text instead, since N2
is a `SpecificAlgorithmTier` member and the type guard only distinguishes
family-vs-specific, not specific-but-uncertain-which-one. Windows CNG/OpenSSL/PKCS#11
markers that don't name a specific primitive contribute a `LINKED_CRYPTO_LIBRARIES`
coverage record instead of a fabricated algorithm claim.

Every native-lens result carries `NATIVE_PRESENCE` + `NATIVE_USAGE_NOT_ANALYZED`
(QDrishti's proven pattern: this lens sees linked libraries, imports, and instruction
bytes at rest, never execution) and `NATIVE_NO_CRYPTO_RESOLVED` when nothing was found —
stated explicitly rather than reading as either "unrecognized" or "proven crypto-free".

## N3 — Constant scanning

`constants.py` uses YARA (`yara-python`) with a two-rule starter set: the AES forward
S-box (FIPS 197) and the SHA-256 initial hash values (FIPS 180-4). **Both are derived
algebraically at import time, never hand-typed as hex** — the S-box from its actual
mathematical definition (GF(2⁸) multiplicative inverse + the FIPS 197 affine
transformation), the SHA-256 constants as "the first 32 bits of the fractional parts of
the square roots of the first eight primes," exactly as FIPS 180-4 specifies. This isn't
stylistic: a hand-transcribed 256-byte table is exactly the kind of transcription error
this project's own principles warn against (handoff doc §7.5, about the bignum
materializer — the same reasoning applies here). Confirmed correct against independently-
known FIPS 197 spot-check values in `test_constants.py`, and confirmed to actually fire
against real compiled code: `libsodium.a`'s own SHA-256 implementation embeds the literal
initial-hash constants (found at two offsets, its reference and "cp" variants). No AES
S-box hit is expected or found in that same artifact — libsodium's software AES path is
bitsliced/hardware-only, which the handoff doc calls out by name as a case constant
scanning structurally cannot see (§3, §6.1).

**This is two rules, not the eventual full set** (the architecture doc's own measured
ceiling — 20/48 clean, 1/48 lightly obfuscated, handoff §3 — is exactly why overclaiming
from either two rules or forty would be dishonest). Confidence is capped via the Phase 1
table's `N3_CONSTANTS` entries regardless.

## Packer detection

`packer.py` detects UPX only — via its magic string and section names — confirmed against
a **real** `upx --best`-packed `/bin/ls` (138216 → 59112 bytes, built inside the corpus
Docker image) with the unpacked control (the real ELF fixture from N2's tests) confirmed
not to false-positive.

**PyArmor and MPRESS are not implemented.** QDrishti has detectors for both — confirmed by
the requirements audit, including a dedicated regression test for a past MPRESS
false-positive — but this project doesn't have QDrishti's actual detection logic to
reference, and this environment has no verified fixture for either packer to test a new
heuristic against. Inventing one without that verification would contradict the project's
own honesty standard more than documenting the gap plainly. Backlog.

## Packer unpack-and-rescan (gap-closure Step 5)

`unpack.py` closes the gap `packer.py` originally flagged: detecting UPX isn't enough per
architecture §4 ("decompress before analysis, otherwise the analysis would be looking at
compressed garbage"). It shells out to a system `upx -d` (list-args `subprocess.run`, never
`shell=True`) and degrades to `CoverageFlag.PACKER_UNPACK_TOOL_MISSING` if `upx` isn't on
`PATH` — the same optional-dependency pattern as ISO/RPM. **Verified end to end against the
real `packed_upx_ls` fixture** inside the corpus Docker image (this dev host's own `upx`
install failed on an unrelated Chocolatey lock-file permissions issue): the packed
59,112-byte file correctly unpacks back to the original 138,216 bytes, with valid ELF magic
and real needed-library names (`libc.so.6`, `libselinux.so.1`) recoverable via `parse_elf`
immediately afterward — proving the unpack-then-rescan chain actually works, not just that
`upx -d` runs. The pipeline (`_internal/pipeline.py`) wires this in: on detecting a packed
file, it unpacks and recursively re-scans the result with an extended containment chain.

## Protector detection + stop-policy (gap-closure Step 4)

`protector.py` detects VM-based protectors (Themida, VMProtect) via publicly documented
section-name/string markers (`.vmp0`/`.vmp1`/`.vmp2`; `.themida`, `Themida`, `WinLicense`)
— the same class of signature tools like Detect It Easy ship openly, not proprietary
reverse engineering performed here.

**Explicit, stated caveat, same standard as PyArmor/MPRESS above:** this environment has no
real Themida/VMProtect samples (both are paid commercial tools) to verify detection
against. Tested only against hand-built synthetic markers, plus a negative check that the
real UPX-packed fixture is *not* misclassified as protected (compression and VM-protection
are different things). Detection accuracy against real protected binaries is unverified;
this is stated plainly, not glossed over.

**What is fully verifiable regardless of signature accuracy is the stop-policy**
(`_internal/pipeline.py`): when `protector.py` fires, the pipeline emits exactly one
`CoverageFlag.ANALYSIS_BLOCKED` record for that file and skips N2/N3/N3b/OID-scanning
entirely — a control-flow guarantee tested directly, independent of whether the detection
signatures themselves would catch a real sample.

## What's out of scope for Phase 3, and why

- ~~Mach-O (N2 for macOS binaries)~~ — closed in gap-closure Phase 2. This environment still
  has no macOS toolchain or SDK, but a real, genuinely compiled-and-linked Mach-O fixture
  (`tests/fixtures/native/libcryptofixture.dylib`) was obtained by cross-compiling with
  `clang`+`lld` (LLVM's Mach-O-capable linker) in a Docker container, targeting
  `x86_64-apple-macosx` without needing `libSystem`/the Apple SDK — see
  `tests/_internal/native/test_macho.py`'s module docstring for exactly how, and its stated
  honest limitation (no real system-framework `LC_LOAD_DYLIB` entry, since nothing links
  against `libSystem` without the SDK). Parsing itself is `native/macho.py`, built on `LIEF`
  (Apache-2.0, in-process, ships real type stubs) rather than a hand-rolled Mach-O parser.
- **N4 (heuristics), N5 (structural matching), N6 (behavioural emulation).** Explicitly
  gated on the Phase 8 spikes (`cwe_checker`, Ghidra throughput) per the phase plan —
  building production code around `cwe_checker` before validating it can actually be driven
  to produce crypto I/O features would repeat exactly the risk
  `docs/decisions/0001-phase-plan.md` calls out.
- **The remaining ~46 algorithms** a mature N3 constant-scanning corpus would eventually
  cover (RC4, Blowfish, Twofish, ChaCha20's constants, SM4, ARIA, ...). Tracked as the
  "coverage backlog" the handoff doc describes (§7.5): each addition is a new YARA rule
  plus a derivation function, following the same algebraic-derivation pattern as the two
  rules here, not hand-typed bytes.
