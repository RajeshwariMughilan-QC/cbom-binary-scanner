# Optimisation-level experiment (Go)

One program ([src/main.go](src/main.go)) built 19 ways, each binary scanned with `cbom-scan`, and the
CBOM scored against what the source actually calls ([ground_truth.json](ground_truth.json)).
Full table: [results.md](results.md) / [results.csv](results.csv). Sigma placement: [sigma_probe.txt](sigma_probe.txt).

## Reproduce

```sh
MSYS_NO_PATHCONV=1 wsl -d Ubuntu -u root -- bash /mnt/e/QClairVoyance/binary_analyzer/experiment_optimization_do/build.sh
.venv/Scripts/python.exe scripts/scan_dir.py experiment_optimization_do/bin --out experiment_optimization_do/scans --jobs 4 --full
.venv/Scripts/python.exe experiment_optimization_do/analyze.py
MSYS_NO_PATHCONV=1 wsl -d Ubuntu -u root -- bash /mnt/e/QClairVoyance/binary_analyzer/experiment_optimization_do/probe_sigma.sh
```

## Two Go compilers, because the flags only exist in one

| Flag in the table | gc (the standard `go build`, Go 1.23.12) | gccgo 13.3 (GCC back end, libgo = Go 1.18 stdlib) |
|---|---|---|
| -O0 | `-gcflags=all="-N -l"` (no optimisation, no inlining) | `-O0` |
| -O2 / -O3 | no levels; the default build is the only optimised mode | `-O2`, `-O3` |
| -Os | does not exist; nearest is `-ldflags="-s -w"` (strip) | `-Os` |
| LTO | does not exist; the linker always removes unreachable functions | `-flto` (+ `-ffunction-sections -fdata-sections -Wl,--gc-sections` variant) |

gccgo is linked with `-static-libgo` so crypto/* is inside the binary. Two extra builds use the default
dynamic libgo (crypto/* stays in `libgo.so`). All 19 binaries ran and printed identical output.

## Probes built into the program

* **Unused helper** `unusedLegacyDES` is never called and is the only user of `crypto/des`.
* **Hand-written ChaCha20** whose constant `sigma = "expand 32-byte k"` is a package-level table in user code.
* 15 library calls: AES, AES-GCM, AES-CBC, RC4, MD5, SHA-1, SHA-256, SHA-512, HMAC, RSA, ECDSA, P-256, Ed25519, CSPRNG, TLS 1.2.

## What the optimiser did to the evidence

| Build | unused helper symbol | `main.sigma` table | where the sigma bytes are | `quarterRound` symbol |
|---|---|---|---|---|
| gc -N -l / gc default | removed (linker dead-code pass, at every setting) | kept | `.noptrdata`, 16 contiguous bytes | kept |
| gccgo -O0 (±LTO) | **kept** | kept | `.data`, 16 contiguous bytes | kept |
| gccgo -O2 (±LTO) | removed | symbol gone | anonymous 16-byte SIMD constant in `.rodata` (`movdqa`) | kept |
| gccgo -O3 (±LTO) | removed | symbol gone | same `.rodata` constant | **inlined away** |
| gccgo -Os (±LTO, ±gc-sections) | removed | symbol gone | **no table**: two `movabs $0x3320646e61707865 / $0x6b20657479622d32` immediates | kept |

So the table in the question holds for gccgo: -O0 keeps the dead helper, -O2/-O3 delete it, and -Os moves
the constant table into instructions. gc behaves the same at every setting: its linker always deletes
unreachable functions, and it never folds a package `var` into immediates.

**LTO changed almost nothing.** Symbols went from 75,521 to 75,483 at -O0, and the size changed by under 0.1%. LTO only
covers objects compiled with `-flto`, which here is just `main.go`. `libgo.a` is GCC's prebuilt, non-LTO -O2
archive, so every library function name survives. LTO did not remove library names, because the library was never part of the LTO pass.
Removing names took `-s`/`-w` stripping. LTO plus `--gc-sections` saved only another 2.5%.

## What the scanner found

| Build | ground-truth recall (15 library calls) | hand-written ChaCha20 | dead DES |
|---|---|---|---|
| gc, any optimisation, unstripped | **14/15** (misses AES-CBC) | found via sigma table | not reported |
| gc, `-s -w` | 13/15 (also misses AES-GCM) | found | not reported |
| gccgo static, -O0 / -O2 / -O3 | 5/15 | found (`.data` at O0, `.rodata` at O2/O3) | not reported |
| gccgo static, -Os | 5/15 | **lost**: constant is now immediates | not reported |
| gccgo static, stripped | 5/15 | as above | not reported |
| gccgo dynamic libgo | **0/15** | found | not reported |

Conclusions:

1. **For gc, the optimisation level does not matter to the scanner.** `-N -l` and the default build score the same.
   Only stripping costs anything: one finding, AES-GCM.
2. **For gccgo the compiler matters far more than the -O level.** Recall is 5/15 at every level.
   The unstripped static binaries carry `crypto_1rsa.GenerateKey`, `crypto_1sha256.Sum256`, `crypto_1ecdsa.Sign`, ...
   (gccgo mangles `/` as `_1`), and the scanner reads none of them. The dynamic builds import those same names
   from `libgo.so` and score 0/15. This is a scanner gap: gccgo symbol demangling and libgo dynamic imports
   are not handled, and gccgo binaries have no gc pclntab or buildinfo.
3. **-Os is the only level that removes evidence the scanner was using.** It turns the hand-written ChaCha20
   sigma table into immediates, and the constant-table hit disappears. -O2/-O3 only move the table to `.rodata`,
   where it is still found. This is the "constants moved from tables into instructions" effect.
4. **The dead-code probe is confounded.** `crypto/tls` itself links `crypto/des` for 3DES suites, so DES code
   and the DES S-box stay in every static gccgo binary whatever the -O level. The scanner never reported single
   DES in any build, not even gccgo -O0, where `main.unusedLegacyDES`, `crypto_1des.NewCipher` and the S-box are
   all present. It did report 3DES for gc builds.
5. **Naming:** the sigma table is reported as `chacha20-poly1305`, but this program has no Poly1305.
   gccgo's vendored library symbols also produce a separate bare `chacha20` finding.

## Scanner root causes (traced in the code)

Inventory semantics: library code that is linked into the binary counts as present, even if `main` never calls it.

### Misses

| Miss | Root cause |
|---|---|
| gccgo: 10/15 library calls (RSA, ECDSA, P-256, SHA-256, HMAC, RC4, GCM, CBC, CSPRNG, TLS); dynamic libgo 15/15 | Go attribution reads only gc's `pclntab` (`native/go_pclntab.py` `scan_go_symbols`); gccgo has none. The ELF symbol path then drops every name containing `.` or `/` (`native/symbol_rules.py` `_c_name`), on the assumption that Go names are the pclntab's job. gccgo names (`crypto_1rsa.GenerateKey`) fall between the two. `registry_ref_of` already maps them correctly (rsa, aes, gcm, des); only the filter blocks them. The same filter hides the `U crypto_1…` imports from `libgo.so`. |
| AES-CBC, every build | `crypto/cipher` is deliberately absent from `_PACKAGES`, and `_FUNCTIONS` has no `cipher.NewCBCEncrypter` (or NewCTR/OFB/CFB) entry. No Go mode is ever reported from names. |
| AES-GCM in gc `-s -w` | GCM was only ever found through the assembly data symbol `gcmPoly` in `.symtab` (it has no `.`/`/`, so it passes `_c_name`). `-s` removes `.symtab`, and pclntab has no `cipher.NewGCM` rule. |
| DES (gccgo, where the code and S-box really are linked) | The DES profile's byte markers are only OpenSSL `DES_SPtrans` and the mbedTLS SP tables. Go keeps the raw FIPS S-boxes (`sBoxes [8][4][16]uint8`), which no marker covers. The `crypto_1des.*` names are dropped as above. |
| Hand-written ChaCha20 at -Os | The only marker is the 16 contiguous bytes `expand 32-byte k`; at -Os the constant becomes `movabs $0x3320646e61707865` / `$0x6b20657479622d32`. |

### False positives (no such code in the binary)

| Finding | Builds | Evidence it fired on | Why it is wrong |
|---|---|---|---|
| `sha3` | every static gccgo, stripped too | api marker strings `SHA3_224/256/384` | They are gccgo export data for the `crypto.Hash` enum (`const SHA3_224 <type 3> = 10`). libgo 1.18 links no SHA-3; there are no Keccak round constants. |
| `3des` | every gc build | `go_buildinfo.py`, GODEBUG `tls3des=1` | `go 1.18` in go.mod stamps compatibility defaults. No `crypto/des` function is linked (the program never handshakes), and the binary contains no DES S-box. This is a policy setting reported as an algorithm, at high confidence. |
| `tls` 1.0 | every gc build | GODEBUG `tls10server=1` | It is the same kind of policy stamp. It also ignores `MinVersion: tls.VersionTLS12` in the code. |

### Wrong or duplicate labels

* `expand 32-byte k` is reported as **chacha20-poly1305**. The constant is ChaCha20's (Salsa20 shares it), and says nothing about Poly1305 (`x1/profiles.py` `CHACHA20_POLY1305.fixed_byte_markers`).
* The same algorithm gets several spellings from different producers in one CBOM: `sha-512/224` (Go map) and `sha-512-224` (constants); `sha3` (api markers) and `sha-3` (pclntab); `sha256-compression` / `sha512-compression` beside `sha-256` / `sha-512`. Counts are inflated and the names do not agree.
* gccgo's bare `chacha20` comes from the api marker `chacha` inside the DWARF producer string `-fgo-pkgpath=golang.org/x/crypto/chacha20`. The code is real (vendored for TLS), but it is attributed to a compiler command line, and it disappears when stripped.

## After the fixes (same 19 binaries)

Full design and sources: [docs/research/0015](../docs/research/0015-gccgo-and-optimisation-levels.md).
Per-build table: [results_scans_fixed.md](results_scans_fixed.md) (the "before" table is [results.md](results.md)).
Both are scored strictly: AES-GCM and AES-CBC count only as AES with that mode. The "before" column below keeps
the first, looser scoring, where a bare `gcm` counted as AES-GCM. Under the strict scoring, the old gc builds
score 13/15.

| Build | recall before | recall after | still missed |
|---|---|---|---|
| gc, unstripped (`-N -l` or default) | 14/15 | 14/15 | AES-CBC |
| gc, `-s -w` | 13/15 | **14/15** | AES-CBC |
| gccgo static, -O0 / -O2 / -O3 / -Os, ±LTO | 5/15 | **15/15** | — |
| gccgo static, stripped (any level, incl. `--gc-sections`) | 5/15 | **12/15** | AES-CBC, AES-GCM, P-256 |
| gccgo with `libgo.so` | 0/15 | **13/15** | AES-CBC, AES-GCM |

The `sha3`, `3des` and TLS 1.0 false positives are gone. The unused DES helper is visible exactly where
it survives: `gccgo -O0` with `libgo.so` imports `crypto_1des.NewCipher` and reports DES; `-O2` drops the helper
and DES with it. The hand-written ChaCha20's constant is found as a table at -O0/-O2/-O3 and as two packed
immediates at -Os. In the `libgo.so` builds, where it is the only copy, it is reported as `salsa20-family`
until a named member is also present. A named member is present here, because libgo's vendored chacha20 is in
the runtime package graph.

| Root cause above | Fix |
|---|---|
| gccgo names fall between the pclntab path and the C path | `native/gccgo.py` decodes both GCC schemes (names.cc) and reads `.go_export` + `PKGPATH..import`; `read_go_names` feeds one Go package map for gc and gccgo |
| No Go mode reported; GCM only via `gcmPoly` | modes reported where Go binds them to a cipher: AES's own constructors, fips140 AES, crypto/tls `cipherAES`/`aeadAESGCM*`/`cipher3DES`; curve constructors `elliptic.P*`/`ecdh.P*` |
| DES S-box not covered | `DES_SBOXES_FIPS46_3` from Go's `const.go`, generated only after DES on its tables passes all 470 NIST SP 800-17 CAVP vectors |
| ChaCha constant only as a table | N3c rule for the four words, including the packed `movabs` pairs |
| `sha3` from export data | name markers read only from the program image (`placement.image_bytes`) |
| `3des` / TLS 1.0 from GODEBUG | each setting names the code it governs (from Go source); no asset unless that code is linked |
| `chacha20-poly1305` label | constant moved to a `salsa20-family` component profile |
| Duplicate spellings | assets keyed by the registry's `name_key`; mode added to the asset identity |
| Compression assets beside their algorithm | `component_of` on profiles; `correlator/components.py` folds them in |

### Not fixed, on purpose

* **AES-CBC in the gc 1.23 amd64 build.** The program's `cipher.NewCBCEncrypter(aesBlock)` is generic: the same
  function serves 3DES in crypto/tls, and CycloneDX has no shape for "CBC over an unknown cipher". Reporting
  AES-CBC here would be an inference, not a fact the binary states.
* **P-256 and the AES modes in stripped gccgo.** With no symbols, only whole packages are known, and
  `crypto/elliptic` names no one curve. libgo stores P-256 only as a decimal string; matching decimal text would add
  about 35% to the big-integer scan on every file to recover one curve in one artifact class.

## Across GCC releases (35 binaries)

`build.sh` now also builds with gccgo 9.5, 10.5, 12.4 and 14.2 (Ubuntu 24.04 packages): static,
static stripped, and `libgo.so`. GCC 9's libgo is Go 1.12, which predates `crypto/ed25519`, so
the Ed25519 call is in `src/ed25519_use.go` behind a `go1.13` build constraint
(`ed25519_absent.go` otherwise). `build_log.tsv` records that in `gt_exclude`, and GCC 9 is
scored on 14.

| GCC | symbol scheme | static | stripped | `libgo.so` |
|---|---|---|---|---|
| 9.5 | `crypto..z2frsa` | 14/14 | 11/14 | 12/14 |
| 10.5 | `crypto..z2frsa` | 15/15 | 12/15 | 13/15 |
| 12.4 | `crypto_1rsa` | 15/15 | 12/15 | 13/15 |
| 13.3 | `crypto_1rsa` | 15/15 | 12/15 | 13/15 |
| 14.2 | `crypto_1rsa` | 15/15 | 12/15 | 13/15 |

The underscore scheme begins at GCC 11, not 10 as first written. GCC 9's `libgo.so` build also
reports DES, because its Go 1.12 `crypto/des` has an `init()` that `main` must call. Later libgos
build the DES table under `sync.Once`, with nothing to reference.
