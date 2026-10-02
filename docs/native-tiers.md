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

## Go `pclntab` symbol recovery (N2-adjacent)

`native/go_pclntab.py`. Go statically links everything and is routinely shipped with
`-ldflags="-s -w"`, so the import/export scanning the rest of N2 does finds nothing: a Go
binary has no dynamic crypto library to name and no symbol table to read. It does,
however, always embed `pclntab` — the PC→function-name table the runtime needs for stack
traces — and **that survives stripping**.

Measured on a real shipped `docker.exe` (43.6 MB): 40,020 function names recovered,
**21 crypto packages**, of which 14 named an algorithm the rest of the scanner reported
nothing for — ECDSA, ECDH, Ed25519, `crypto/elliptic`, and shipped DES, RC4 and MD5 among
them. Whole-artifact asset count went from 22 to 37, and `ml-kem` and `aes` escalated from
`medium` to `very_high` because the Go evidence corroborated the existing N3 constant hits.
Full research and measurements: `docs/research/0002-go-pclntab-symbol-recovery.md`.

Three design points worth knowing before touching this:

- **One evidence record per package, not per function.** `crypto/tls` contributes 548
  names in `docker.exe`; 548 records would swamp the evidence list to say a single thing.
  The count rides along in `detection_method` and `Location.function` carries a real
  recovered symbol.
- **Reachability is `REACHABLE` at `LOW` confidence, and `invoked` stays `UNKNOWN`.** Go's
  linker drops unreferenced functions, so a surviving name means *something referenced it*
  — genuinely stronger than a constant sitting in an unreferenced vendored table. But
  `reflect` and `//go:linkname` retain otherwise-dead code, so the honest claim is
  "linked, not proven invoked". Only M6 observes invocation.
- **The header is validated, not trusted.** The magic is four bytes and the modern header
  carries a reserved slot where `textStart` used to live. Reading the header without
  accounting for that slot yields a `funcnameOffset` that is really a virtual address —
  and on a large enough binary it still lands inside the name table and produces
  convincing output. That misparse *passes* on `kubectl.exe` and fails on `docker.exe`,
  which is why `_plausible_name_table` exists and why
  `test_rejects_header_read_without_the_reserved_slot` is in the suite.

### Address recovery, and the version matrix

`build_function_index` reads `functab` to recover every function's address and name, so a
hit can carry `Location.address` as well as `Location.function`, and so *other* producers
holding a code address can resolve it to a symbol via `function_at()` — `Location.function`
is `None` on all 20,256 evidence records today, and on a stripped Go binary nothing else in
the scanner can name an address. `functab`'s shape changed at go1.18 (pointer-sized
absolute entries became `uint32` offsets from `textStart`, and `_func.nameOff` moved with
them), which is an off-by-one-word error that still produces a plausible-looking index — so
both branches are verified against real binaries.

**Careful with `textStart`.** Go's runtime source says it is "no longer stored as it
requires a relocation". Measured, that is not yet true of anything shipped: every 1.18,
1.19, 1.21 and 1.23 build carries a real base in that slot, and 1.16/1.17 store absolute
addresses directly. The implementation uses it where populated, treats zero as absent, and
degrades to text-relative addresses rather than inventing a base —
`GoFunctionIndex.addresses_are_absolute` says which, because comparing a relative offset
against a virtual address from elsewhere yields a confidently *wrong* symbol rather than
none. A hit whose address would be relative reports no address at all.

`corpus/scripts/fetch_go_fixtures.py` supplies the ground truth: the Go distribution's own
`go` and `gofmt` binaries from seven releases (1.15 through 1.23), each compiled by the
release that ships it and checksum-verified against `go.dev/dl` — real multi-version
fixtures with no Go toolchain, no Docker and no build step. Two per format branch, never
one, because the `textStart` misparse passed on a single binary. `go` links most of the
standard crypto library and is the positive fixture; `gofmt` links none and is the negative
control. Output is gitignored under `corpus/build/go/`, so
`tests/_internal/native/test_go_pclntab_corpus.py` skips on a clean checkout.

Go ≤ 1.15 uses the go1.2 header, a different shape this parser does not read. That is a
*reported* gap, not a silent one: `find_pclntab` refuses while `is_go_binary` still returns
`True`, so the pipeline emits `GO_BUILDINFO_STRIPPED`. Same for `garble`-obfuscated
binaries, which scramble `pclntab`. A Go artifact reading as "no crypto here" would be a
false negative dressed as a clean scan, and there is a corpus test for exactly that.

Still out of scope, tracked rather than silently missing: `moduledata` and type recovery,
and the go1.2 header format.

## Go `buildinfo` — exact versions, and the crypto policy a build shipped with

`native/go_buildinfo.py`. The same blob neighbourhood as `pclntab`, a different kind of
evidence. Every Go binary embeds the output of `go version -m`.

**Exact dependency versions.** `kubectl.exe`: 83 modules with their versions, stated by the
artifact. M5's fingerprinting has to *infer* a version from banner strings — which is why
`LIBRARY_PRESENCE_VERSION_UNKNOWN` exists — so where both fire they corroborate, and where
M5 could only say "present" this names the version. Emitted as `LibraryFingerprint` with
`ecosystem="go"`, `source="go_buildinfo"`.

**The crypto defaults the build disabled.** `DefaultGODEBUG` records the compatibility
settings compiled in. `docker.exe` (go1.24.7) ships with **ten** non-default crypto
settings, among them post-quantum key exchange **off** (`tlsmlkem=0`), 3DES and RSA key
exchange restored, TLS 1.0 accepted as a server, and sub-1024-bit RSA keys allowed. These
are facts read off the artifact, so they carry `MaterialTier.M4_MATERIAL` at `VERY_HIGH` —
the same treatment M4 gives a parsed certificate field, for the same reason.

Three things to know before touching this:

- **Polarity is per-setting, never per-digit.** `tls3des=1` weakens; `x509rsacrt=0` also
  weakens. Half the table's secure default is `1` and half is `0`, so reading the digit
  inverts the meaning of half of it — and would look correct on any test using only the
  other half. Every entry cites the Go release that changed its default.
- **Direction decides the shape.** A setting that *enables a weak algorithm* is an
  algorithm-presence claim and mints an asset. One that *disables a strong algorithm*
  (`tlsmlkem=0`) is an absence claim: emitting `SpecificAlgorithm("ml-kem")` for it would
  report the opposite of what the binary does. The schema has no absence hypothesis, and
  `correlator/collapse.py` groups every `ProtocolConfig` under its `protocol_type`, so
  those records do not survive as distinct assets — the coverage detail therefore lists
  every non-default setting. See dossier 0003 for why that gap is left open rather than
  worked around from a producer.
- **Pre-1.18 uses a pointer encoding** — the header holds virtual addresses of the version
  and module strings, and following them needs ELF/PE section parsing. Out of scope, and
  reported as `GO_BUILDINFO_STRIPPED` rather than as a build with nothing in it. Zero
  dependencies from a *vendored* build is a different claim again, and the two are kept
  apart by `dependencies_recorded`.

Unrecognised `GODEBUG` keys are ignored, not guessed at: the namespace is large and mostly
unrelated (`asynctimerchan`, `httpmuxgo121`, `winsymlink`). Build settings other than
`DefaultGODEBUG` are deliberately not emitted — `-ldflags` and `CGO_ENABLED` are
interesting but are not algorithm claims, and harvesting them turns a crypto scanner into
a build-metadata dumper.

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
- **N4 (heuristics), N5 (structural matching), N6 (behavioural emulation).** Still unbuilt,
  and the reasoning has moved on: `docs/research/0001-native-tier-crypto-identification.md`
  found that the range-tracking technique N6 was planned around is **BinCrypto**, not
  `cwe_checker` (that attribution was simply wrong), and that BinCrypto's code is
  CC-BY-NC-SA-4.0 — non-commercial, so unusable here. It also found that structural
  matching's entire published capability is on *symmetric* primitives, which are not what
  drives PQC migration. See `docs/plans/native-tiers-n1-n4-n5-n6.md` for the amended plan.
  The original concern stands and generalises: building production code around an external
  framework before validating it can be driven to produce crypto features would repeat
  exactly the risk `docs/decisions/0001-phase-plan.md` calls out.
- **The remaining ~46 algorithms** a mature N3 constant-scanning corpus would eventually
  cover (RC4, Blowfish, Twofish, ChaCha20's constants, SM4, ARIA, ...). Tracked as the
  "coverage backlog" the handoff doc describes (§7.5): each addition is a new YARA rule
  plus a derivation function, following the same algebraic-derivation pattern as the two
  rules here, not hand-typed bytes.

## N3b-N3c — Constant tables, and constants carried in instructions

Dossiers: [0006](research/0006-instruction-constant-identification.md) (instructions) and
[0007](research/0007-primitive-constant-tables.md) (tables parsed from specifications).

N3 matches a constant as one contiguous byte table (`constants.py`, YARA rules generated from the X1
profiles' `FixedByteMarker`s). Compilers also emit hash initial values and round constants as
instruction operands, one word per instruction, so `instruction_constants.py` (N3c) decodes each
function with Capstone and matches immediates, memory displacements and literal-pool loads against
rules built from the same profiles. Scope is the **function**, matches are width-exact, and a rule
uses only constants one algorithm alone owns (SHA-512's IV, which BLAKE2b shares, names nothing).

**Function boundaries in a stripped binary** (`functions.py`) come from the unwind tables the
runtime needs and `strip` leaves alone: ELF `.eh_frame` FDEs (`pc_begin`, `pc_range`, DW_EH_PE
encodings) and PE32+ `.pdata` `RUNTIME_FUNCTION` entries. Where neither exists (a relocatable object in
an archive, PE32, a build without unwind tables) each executable section is one scope, which is what
matching did before. The reader is bounds-checked and capped: malformed input yields fewer scopes,
never an exception. Tests build `.eh_frame` and `.pdata` by hand from the LSB and PE/COFF layouts (no
toolchain needed), then check the parser against real corpus binaries and the symbol table those
binaries had before they were stripped.
