# 0015 — gccgo binaries, optimisation levels, and what they did to the evidence

**Written:** 2026-10-23. **For:** `native/gccgo.py` (new), the Go name source in
`native/go_pclntab.py`, `placement.image_bytes`, the `governs` column of
`native/go_buildinfo.py`, `correlator/components.py`, and the DES and Salsa20-family markers.
**Amends:** dossier 0002 (Go names are not only `pclntab`) and 0003 (a weak GODEBUG setting
is not by itself proof the algorithm is reachable).

## The measurement that prompted it

`experiment_optimization_do/`: one Go program using 15 standard-library primitives, plus a
never-called helper that is the only user of `crypto/des` and a hand-written ChaCha20 block
whose constant is a package-level table. Built 19 ways: gc 1.23.12 with `-gcflags=all=-N -l`
and default, each with and without `-ldflags=-s -w`; gccgo 13.3 at `-O0/-O2/-O3/-Os`, each
plain, `-flto`, and `-flto -s`, plus two `libgo.so` builds and one
`-Os -flto -ffunction-sections -fdata-sections -Wl,--gc-sections -s`. Every binary printed the
same output.

What the optimiser did (from `nm`, `objdump`, and a byte search):

| Build | unused helper | constant table | where its bytes are |
|---|---|---|---|
| gc, any setting | removed (linker dead-code pass) | kept | `.noptrdata`, 16 contiguous bytes |
| gccgo -O0 | kept | kept | `.data` |
| gccgo -O2 / -O3 | removed | symbol gone | anonymous 16-byte SIMD constant in `.rodata` (`movdqa`) |
| gccgo -Os | removed | gone | two `movabs` immediates, no table |

LTO changed little: 75,521 to 75,483 symbols at -O0, under 0.1% of size, because `libgo.a`
is GCC's prebuilt non-LTO archive and only `main.go` entered the LTO pass.

What the scanner reported **before** this work (recall over the 15 calls):
gc 14/15 unstripped and 13/15 with `-s -w`; gccgo 5/15 at every level; gccgo with `libgo.so`
0/15. False positives: `sha3` in every static gccgo build, `3des` and TLS 1.0 in every gc build.

## Sources, licences read from the files

- **GCC `gcc/go/gofrontend/names.cc`** (releases/gcc-13 and releases/gcc-9) — the encoding
  of every gccgo assembler name, and the rule that compiler-generated names (and only they)
  contain two consecutive dots. **`export.cc`** — the export data header: `v1;`/`v2;`/`v3;`,
  `package NAME`, `pkgpath PATH`. **`go-backend.cc`** — the section name `.go_export`. These
  files carry "Copyright The Go Authors … governed by a BSD-style license", not GCC's GPL;
  nothing from them is vendored or copied — `gccgo.py` implements the rules they state.
- **Go `src/crypto/des/const.go` at go1.23.12** (`vendor/go-crypto-des`, BSD-3-Clause, read
  from the vendored `LICENSE`) — FIPS 46-3's S-boxes as Go stores them, with the
  permutations and key schedule.
- **NIST CAVP `KAT_TDES.zip`** (`vendor/nist-cavp-tdes-kat`, 17 U.S.C. 105 public domain) —
  SP 800-17's ECB known-answer sets, 470 vectors. The SP 800-17 PDF itself is a scan whose
  OCR is unusable for numbers, so the vectors come only from NIST's machine-readable files.
- **Go `src/crypto/tls` and `src/crypto/rsa`, `src/crypto/x509`** in go1.18.10, go1.23.12 and
  go1.26.8 — where each GODEBUG setting is read (`godebug.New` and its `.Value()` callers),
  and which record ciphers bind a mode to AES or 3DES.
- **D. J. Bernstein, "Salsa20 specification" (2005) §10** and **"ChaCha, a variant of Salsa20"
  (2008) §2**, **RFC 8439 §2.3** — the block constants.
- **CycloneDX `cryptography-defs.json`** (vendored) — modes exist only inside a cipher's name
  pattern (`AES[-(ECB|CBC|CFB…)]`), never as an algorithm of their own.

Prior art for gccgo specifically: the Go binary tools this project has read (dossier 0002)
work from gc's `pclntab`. Their behaviour on gccgo was not surveyed, so nothing is claimed
about them here.

## What we adopt

1. **gccgo names reach the existing Go package map.** `read_go_names` returns gc `pclntab`
   names, or gccgo's decoded symbols plus its package list; `scan_go_symbols` and the GODEBUG
   check read the same value. Both GCC schemes are decoded, chosen once per binary (a GCC 9 or
   10 build spells `/` as `..z2f`; the underscore scheme starts at GCC 11 — see the addendum). The package list is the `.go_export` `pkgpath` headers —
   which survive `-s` — and the `PKGPATH..import` initialisers, which a program references for
   every package it transitively imports that has one, so a `libgo.so` build names its imports.
   A package with no `init()` gets only an unreferenced dummy (names.cc), so this list is a
   lower bound: GCC 9's libgo `crypto/des` has an `init()` and is named, while later libgos
   build its table under `sync.Once` and it is not.
2. **Name-shaped markers are read from the program image only** (`placement.image_bytes`:
   SHF_ALLOC sections plus the string tables a symbol table links). `.go_export` holds every
   linked package's declarations — `const SHA3_224 <type 3> = 10` is the `crypto.Hash` enum —
   and debug info and `.comment` describe the program rather than being part of it.
3. **A GODEBUG setting is evidence only where the code it governs is linked.** Each table
   entry names, from the Go source of every release it spans, the functions that read the
   setting or implement what it re-enables (`tls3des` → `crypto/tls.cipher3DES`;
   `tls10server` → `crypto/tls.(*Conn).readClientHello`). Otherwise it stays in the coverage
   detail, marked "governed code not linked". Unreadable names cannot confirm it.
4. **A mode is reported only where Go's code binds it to a cipher.** `cipher.NewCBCEncrypter`
   and `cipher.NewGCM` accept any `cipher.Block` (crypto/tls hands them 3DES as well as AES),
   so they name nothing CycloneDX can express. AES's own constructors
   (`aesCipherGCM.NewGCM`, `aesCipherAsm.NewCBCEncrypter` on s390x/ppc64,
   `fips140/aes.NewCBCEncrypter` from go1.24) and crypto/tls's record ciphers (`cipherAES`,
   `aeadAESGCM`, `aeadAESGCMTLS13`, `cipher3DES`) do. The curve constructors
   `elliptic.P224/P256/P384/P521` and `ecdh.P256/P384/P521` name their curve the same way.
5. **Mode is part of an asset's identity**, beside key size and curve: CycloneDX writes one
   mode per component, so AES-GCM merged into AES-CBC reported whichever came first. And
   **an algorithm's name compares by `crypto_registry.name_key`**, the registry's own spelling
   rule, so `sha-512/224` (Go map) and `sha-512-224` (constant scan) are one asset.
6. **Shared building blocks fold into the algorithms they belong to.** `DetectionProfile.
   component_of` lists the members per the defining standard (FIPS 180-4 for the SHA-2
   compression constants, FIPS 202 and SP 800-185 for Keccak-f[1600], RFC 7693 for BLAKE2,
   the Salsa20/ChaCha papers for the block constant). Beside a member the component is
   corroborating evidence for it; alone it is the coarser claim it always was.
7. **The block constant is `salsa20-family`, not `chacha20-poly1305`.** It proves the
   Salsa20/ChaCha core and nothing about Poly1305. It is matched as a 16-byte table (N3) and,
   new, as its four words in instructions, including the two packed `movabs` pairs `-Os`
   produced (N3c `OperandRule`, all four words required).
8. **FIPS 46-3's S-boxes are a DES marker**, generated from Go's `const.go` only after DES on
   that file's tables reproduces all 470 NIST vectors. Three hand-picked vectors were tried
   first and did not catch a single-entry change; the full CAVP suite catches every one of
   the 512 (`tests/_internal/x1/test_des_tables.py` mutates each).

## What we reject

- **CBC/CTR/OFB/CFB as stand-alone algorithms.** No CycloneDX shape exists for "CBC over an
  unknown cipher". The gc 1.23 amd64 program's own `cipher.NewCBCEncrypter(aesBlock)` is
  therefore not reported as AES-CBC; it is a correct miss, not a gap to paper over.
- **Big-integer constants as decimal text.** libgo 1.18 builds P-256 with
  `big.Int.SetString(…, 10)`, so a stripped gccgo binary holds the prime only as 78 ASCII
  digits. Matching that adds a pattern per constant (~100 on 292, roughly +35% N3b time on
  every file) to recover one curve in one artifact class whose unstripped builds already name
  it. Not shipped; revisit if a corpus shows decimal-only storage elsewhere.
- **Inferring a mode from "AES is the only block cipher linked".** True in this program,
  false the moment a binary links two.

## Result

Same 19 binaries, after: gc 14/15 at every setting, stripped or not; gccgo 15/15 unstripped
at every level, 12/15 stripped, 13/15 with `libgo.so`. No `sha3`, `3des` or TLS 1.0 false
positives. The dead helper is visible exactly where it survives: `gccgo -O0` with `libgo.so`
imports `crypto_1des.NewCipher` and reports DES, `-O2` does not. Remaining misses are the
rejections above: AES-CBC where the mode is generic, and P-256 in stripped gccgo.

## Addendum, 2026-10-23 — across toolchain releases

**gccgo 9.5, 10.5, 12.4, 13.3 and 14.2** (Ubuntu 24.04 archive packages), each built static,
static stripped, and against `libgo.so`, plus the full 13.3 optimisation matrix: 35 binaries,
identical output. GCC 9's libgo is the Go 1.12 standard library, before `crypto/ed25519`, so
the program's Ed25519 call sits behind a `go1.13` build constraint and GCC 9 is scored on 14.

| GCC | symbol scheme (measured) | static | stripped | `libgo.so` |
|---|---|---|---|---|
| 9.5 | `crypto..z2frsa` | 14/14 | 11/14 | 12/14 |
| 10.5 | `crypto..z2frsa` | 15/15 | 12/15 | 13/15 |
| 12.4 | `crypto_1rsa` | 15/15 | 12/15 | 13/15 |
| 13.3 | `crypto_1rsa` | 15/15 | 12/15 | 13/15 |
| 14.2 | `crypto_1rsa` | 15/15 | 12/15 | 13/15 |

The measurement corrected this dossier's first version: the underscore scheme begins at
GCC 11, not 10. Decoding was unaffected (the scheme is detected per binary), and the old
scheme now has real GCC 9 and 10 binaries behind it rather than only GCC 9's source.

**Go 1.24.13, 1.25.14, 1.26.10 and 1.27.3** joined the `pclntab` fixtures
(`corpus/scripts/fetch_go_fixtures.py`, checksums from go.dev). They found two things the
1.15–1.23 set could not:

- **From go1.26 the header's `textStart` slot is empty**, as `runtime/symtab.go` had said it
  would be. Names still parsed; addresses went relative. `text_start_of` now takes the base
  from the container the way Go's own tools do (`cmd/internal/objfile`: ELF `.text` address,
  PE ImageBase + `.text` RVA; `debug/gosym` prefers it to the slot), and equals the slot in
  every 1.18–1.25 fixture where both exist.
- **go1.24's FIPS module moved the algorithms** into `crypto/internal/fips140/*`, and
  go1.26/1.27 added the public `crypto/hpke` and `crypto/mldsa`: the go tool's inventory
  silently lost HKDF and SHAKE at 1.24 and HPKE at 1.26. Mapped from the go1.26.8 source tree;
  `_NAMES_NO_ALGORITHM` now lists every crypto package that names nothing, and a corpus test
  fails on any crypto package in neither table — the tripwire the 1.24 move had no one to trip.
  Import paths are compared after reversing the linker's `%xx` escaping
  (`cmd/internal/objabi.PathToPrefix`: `entropy/v1.0.0` is written `v1%2e0%2e0`).
