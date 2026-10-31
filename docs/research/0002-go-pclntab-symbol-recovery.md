# Dossier 0002 — Go `pclntab` symbol recovery

**Date:** 2026-09-25. **Status:** complete; built, and extended 2026-09-26 with the
version matrix and `functab` address recovery (see the two sections at the end).
**Verdict: build it.**
**Gates:** a new native producer, N2-adjacent. Supersedes the "Go binaries additionally
get function-name recovery from Go's embedded metadata" footnote in
`docs/plans/native-tiers-n1-n4-n5-n6.md` Phase N1 — **this does not need Ghidra** and
must not wait behind it.
**Method:** format facts taken from the Go runtime source, then **verified empirically
against real Go binaries**, because the secondary documentation is wrong in a way that
would have shipped a bug (see "The trap").

## Why this is worth building — measured, not argued

The question was whether this yields findings the scanner does not already produce. It
does, and the delta was measured rather than estimated.

**Subject:** `docker.exe` (43.6 MB, Go 1.20+ format, Windows PE) — a real shipped
production binary, not a fixture.

Current scanner: **22 assets**, 20,256 evidence records, 4.3 s.
Its `pclntab` names **40,020 functions**, of which 1,488 are crypto-relevant.

Cross-referencing the two:

| Go package | Algorithm | Functions | Reported today? |
|---|---|--:|---|
| `crypto/tls` | tls | 548 | **no** |
| `crypto/x509` | x.509 | 208 | **no** |
| `crypto/elliptic` | elliptic-curve | 85 | **no** |
| `crypto/ecdsa` | ecdsa | 80 | **no** |
| `crypto/ecdh` | ecdh | 37 | **no** |
| `crypto/cipher` | block-cipher modes | 26 | **no** |
| `crypto/des` | **des — deprecated** | 19 | **no** |
| `crypto/ed25519` | ed25519 | 17 | **no** |
| `crypto/md5` | **md5 — broken** | 14 | **no** |
| `crypto/rand` | csprng | 5 | **no** |
| `crypto/rc4` | **rc4 — broken** | 5 | **no** |
| `crypto/hmac` | hmac | 3 | **no** |
| `golang.org/x/crypto/ed25519` | ed25519 | 3 | **no** |
| `golang.org/x/crypto/pbkdf2` | pbkdf2 | 1 | **no** |
| `crypto/internal/fips140/mlkem` | ml-kem | 46 | yes (N3 + N3b) |
| `crypto/rsa` | rsa | 33 | yes |
| `crypto/sha1`, `sha3`, `sha512`, `sha256`, `aes` | — | 51 | yes |

**14 of 21 packages are new.** That count is a conservative floor: the coverage check
matched loosely on name prefixes, so `sha-1` is scored "covered" on the strength of an
`sha-256` asset when no SHA-1 asset actually exists.

### Why the new ones are the ones that matter

- **ECDSA, ECDH, Ed25519, elliptic — 219 functions, zero assets today.** The scanner
  currently sees `secp256r1` and `curve25519` as *constants* (N3b). A curve constant
  cannot tell you whether the curve is used for **signing** or **key agreement**, and
  those are different migration tickets with different replacements (ML-DSA vs ML-KEM).
  `crypto/ecdsa.Sign` and `crypto/ecdh.(*PrivateKey).ECDH` say which, by name.
- **DES, RC4, MD5 — deprecated and broken primitives shipped in a production CLI**,
  currently reported as nothing at all. These are findings in their own right.
- **TLS and X.509 — 756 functions.** Protocol and certificate context, which ADR 0006
  deferred pending M4.
- **`location.function` is `None` on all 20,256 evidence records today.** `pclntab` is a
  PC→name table, so it also supplies the function name for *other* tiers' hits, turning
  "crypto somewhere in this 43 MB binary" into "crypto in this named function". That is a
  cross-cutting improvement, not just a new producer.

### The reachability property, which is close to unique to Go

Go's linker performs dead-code elimination, and `pclntab` describes only the functions
that survived into the final binary. So `crypto/ecdsa.Sign` being present is materially
stronger evidence than a constant being present: the constant may be in an unreferenced
table inside a vendored library, whereas the function was *linked because something
called it*. This is a genuine `reachability` signal on a field that is `unknown` for
every record today. It is not proof — reflection and `//go:linkname` can retain
otherwise-dead code — so the honest ceiling is "linked, not proven invoked", and it must
be recorded as that rather than as runtime observation.

## The trap — why this was verified against binaries and not just read

The canonical `pcHeader` layout question is whether a `textStart` slot sits between
`nfiles` and `funcnameOffset`. The secondary documentation contradicts itself: the
OpenTelemetry eBPF profiler's `gopclntab.md` states that Go 1.16 has `textStart` and that
Go 1.18 *added* `cuOffset`. That is backwards. The current Go runtime source settles it:

```go
type pcHeader struct {
    magic      abi.PCLnTabMagic
    pad1, pad2 uint8
    minLC      uint8
    ptrSize    uint8
    nfunc      int
    nfiles     uint
    // The next field used to be textStart. This is no longer stored
    // as it requires a relocation. [...] This unused field can be
    // removed in coordination with Delve.
    _ uintptr
    funcnameOffset uintptr
    cuOffset       uintptr
    filetabOffset  uintptr
    pctabOffset    uintptr
    pclnOffset     uintptr
}
```

So the slot exists in the modern format and is now *reserved and unused* — read past it,
never trust its contents.

Decoding `docker.exe` and `kubectl.exe` both ways makes the consequence concrete:

| Reading | `funcnameOffset` | First names | Verdict |
|---|---|---|---|
| with the slot | `0x60` | `go:buildid`, `internal/abi.(*RegArgs).Dump`, … | correct |
| without the slot | `0x401000` | plausible-looking text **in kubectl**, garbage in docker | **wrong** |

The wrong reading picks up the residual `textStart` value (`0x401000` — a PE image
virtual address) and treats it as a file offset. On `kubectl.exe`, a 58 MB binary, that
offset happens to land inside the name table anyway and yields convincing output. **On a
single-sample test it would have passed.** It fails on `docker.exe`.

Two rules fall out, and both go into the implementation:

1. **Validate on more than one binary, always.** One sample was enough to make a wrong
   parser look right.
2. **Sanity-check `funcnameOffset` before trusting it** — it is an offset from the header,
   so it must be small, must be less than `cuOffset`, and the region must begin with
   ASCII-printable null-terminated strings. A value that looks like a virtual address
   (`0x400000`+) is the signature of exactly this misparse.

## Format reference — verified

**Magics** (from `internal/abi/symtab.go`), chosen so that a byte-swapped read never
collides, which is how endianness is determined:

| Magic | Go versions | `textStart` slot |
|---|---|---|
| `0xFFFFFFFB` | 1.2 – 1.15 | n/a — different header shape |
| `0xFFFFFFFA` | 1.16 – 1.17 | no |
| `0xFFFFFFF0` | 1.18 – 1.19 | yes |
| `0xFFFFFFF1` | 1.20 and later | yes |

**Header (1.16+):** `magic uint32`, `pad1 uint8`, `pad2 uint8`, `minLC uint8`,
`ptrSize uint8`, `nfunc int`, `nfiles uint`, [`_ uintptr` on 1.18+], then five
pointer-sized offsets: `funcnameOffset`, `cuOffset`, `filetabOffset`, `pctabOffset`,
`pclnOffset`. All offsets are **relative to the start of the header**, all integer widths
after the first 8 bytes follow `ptrSize`.

**`funcnametab`** is a concatenation of NUL-terminated strings; a function's name is found
by byte offset, not index (this changed in 1.16 — before that it was an index). Its extent
is `[funcnameOffset, cuOffset)`, which is what bounds the read.

**`functab`** in 1.18+ is `{entryoff uint32, funcoff uint32}` — 8 bytes per entry,
`entryoff` relative to the module's text base. Pre-1.18 the entries are pointer-sized, so
16 bytes on 64-bit.

**Locating it.** Usually `.gopclntab`, but depending on linker and build it can be
`.data.rel.ro.gopclntab`, and on PE it is not a named section at all. Both binaries tested
here required a **magic scan** rather than a section lookup, so scanning is the primary
strategy and the section name is an optimisation.

## Prior art and licences

- **`mandiant/GoReSym`** — the reference implementation for this exact task: parses
  `pclntab`, `moduledata` and `buildinfo`, handles PE/ELF/Mach-O and stripped binaries,
  built directly from Go compiler/runtime source so it tracks every runtime version.
  **It is a Go program, not a library we can call from Python**, so it is a correctness
  oracle and a source of version-handling detail, not a dependency. Verify its licence
  before copying any structure definitions from it.
- **Go standard library `debug/gosym`** — BSD-3-Clause, the authoritative parser, also Go.
  Same role: reference, not dependency.
- **OpenTelemetry eBPF profiler `doc/gopclntab.md`** — a useful layout write-up, but
  demonstrably wrong on the `textStart`/`cuOffset` version question. Do not rely on it
  without checking against the runtime source.

Nothing needs to be vendored. This is a pure-Python struct parser over bytes the scanner
has already read — no new runtime dependency, no subprocess, no JVM.

## Scope and acceptance gates

**In scope:** locate the header (magic scan with a section-name fast path), decode it for
all four format versions, read `funcnametab`, map Go crypto package paths to algorithm
names, emit evidence. Vendored paths (`.../vendor/golang.org/x/crypto/...`) normalise to
their upstream package.

**Out of scope for this pass:** `moduledata` and type recovery, per-function address
mapping via `functab` (the name table alone yields the findings above; addresses are the
follow-on that fills `location.function` for other tiers), and obfuscated Go
(`garble` strips and scrambles `pclntab` — that is a `CoverageFlag`, not a silent miss).

**Gates:**

1. Both `docker.exe` and `kubectl.exe` parse, and the deliberately wrong header reading is
   a regression test — it must fail the sanity check, not produce names.
2. ~~A binary per format version.~~ **Done — see the 2026-09-26 addendum.** Seven real
   releases, two fixtures per format branch, via `corpus/scripts/fetch_go_fixtures.py`.
3. A non-Go binary must yield nothing, not a spurious match — the magic is four bytes and
   a 40 MB binary contains a lot of four-byte sequences. The `pad1 == pad2 == 0`, `minLC`,
   `ptrSize` and name-table-plausibility checks are what earn the claim.
4. Deprecated/broken algorithm hits (DES, RC4, MD5, SHA-1) must surface as findings, since
   they are a large part of the measured new yield.
5. Evidence must be honest about strength: "this function is linked into the binary" is
   `DECLARATION_USAGE`-grade at best, never `RUNTIME_OBSERVED`, and reachability is
   "linked, not proven invoked".

## Sources

- Go runtime `pcHeader` / `functab` — https://go.dev/src/runtime/symtab.go
- Magic constants — https://go.dev/src/internal/abi/symtab.go
- `debug/gosym` reference parser — https://go.dev/src/debug/gosym/pclntab.go
- GoReSym — https://github.com/mandiant/GoReSym · write-up:
  https://cloud.google.com/blog/topics/threat-intelligence/golang-internals-symbol-recovery/
- OpenTelemetry layout notes (**contains the version error described above**) —
  https://github.com/open-telemetry/opentelemetry-ebpf-profiler/blob/main/doc/gopclntab.md
- Empirical verification: `docker.exe` 43,590,064 bytes and `kubectl.exe` 58,869,680 bytes,
  Docker Desktop for Windows, both Go 1.20+ format, `ptrSize=8`, little-endian.

## Addendum, 2026-09-26 — the version matrix, verified

The gate above said only go1.20+ was empirically verified and that the older format
branches were "theoretical until a corpus recipe builds real samples". That gap is closed,
and not the way the gate assumed.

**Building a crypto-using Go program across seven toolchains needs seven toolchains and a
container each.** The shortcut: *the Go distribution's own `go` and `gofmt` binaries are Go
binaries, each compiled by the release that ships it.* Downloading a release tarball
therefore yields ground truth for that version's `pclntab` with no build step, no Docker
and no Go toolchain on the host. `go` links most of the standard crypto library (module
checksum verification, GOSUMDB, proxy TLS), so it doubles as a package-attribution fixture;
`gofmt` links none of it and is the negative control.

`corpus/scripts/fetch_go_fixtures.py` does this for seven releases, checksum-verified
against `go.dev/dl`. Results, all measured:

| Release | Magic | Format | `functab` entries | Crypto packages in `go` |
|---|---|---|--:|--:|
| 1.15.15 | `0xFFFFFFFB` | **refused** (go1.2 header) | — | — |
| 1.16 | `0xFFFFFFFA` | no reserved slot | 9,520 | 18 |
| 1.17.13 | `0xFFFFFFFA` | no reserved slot | 10,129 | 18 |
| 1.18.10 | `0xFFFFFFF0` | reserved slot | 10,467 | 18 |
| 1.19.13 | `0xFFFFFFF0` | reserved slot | 10,860 | 18 |
| 1.21.13 | `0xFFFFFFF1` | reserved slot | 12,293 | 18 |
| 1.23.4 | `0xFFFFFFF1` | reserved slot | 13,140 | 18 |

Go 1.15 is in the set deliberately. Its format is *not* supported, and the fixture exists
to prove the refusal is honest: `find_pclntab` returns `None` while `is_go_binary` returns
`True`, so the pipeline emits `GO_BUILDINFO_STRIPPED` rather than reporting a clean scan
with no crypto — which on a Go artifact is a false negative wearing a clean shirt.

Two fixtures per format branch, never one. That is the direct lesson of the `textStart`
trap: a wrong parser passed on `kubectl.exe` and failed on `docker.exe`.

## Addendum, 2026-09-26 — `functab` address recovery

Names alone answer "which algorithms are here". Only addresses answer "which function is
*this* hit in", which is what lets other producers put a symbol on a code address in a
binary with no symbol table. `build_function_index` recovers the full address→name map.

**Layout, verified against all twelve parseable corpus binaries rather than read off:**

| | `functab` entry | `_func.nameOff` at |
|---|---|---|
| go1.16/1.17 | `{entry uintptr, funcoff uintptr}` — **absolute** | `+ptrSize` |
| go1.18+ | `{entryoff uint32, funcoff uint32}` — relative to `textStart` | `+4` |

`functab` holds `nfunc+1` entries; the trailing sentinel marks the end of the text segment
and is what bounds the last function, so an address past the end resolves to `None` instead
of being attributed to whatever happens to be last.

### The runtime source is wrong about `textStart`, for every shipped release

`go/src/runtime/symtab.go` says of the slot:

> The next field used to be textStart. This is no longer stored as it requires a
> relocation. Code should use the moduledata text field instead.

Measured, that is not yet true of anything shipped. **Every 1.18, 1.19, 1.21 and 1.23 build
in the corpus carries a real base (`0x401000`) in that slot**, and 1.16/1.17 do not have the
slot at all but store absolute addresses directly. Either way the index comes out absolute,
on every release tested.

So the comment describes Go tip, not any release a scanned artifact will have been built
with. The implementation uses the slot where it is populated, treats zero as absent, and
degrades to text-relative addresses rather than inventing a base — with
`GoFunctionIndex.addresses_are_absolute` saying which, because comparing a relative offset
against a virtual address from elsewhere silently produces a *wrong* function name rather
than no name. A hit whose address would be relative reports `address=None` instead.
`test_the_reserved_text_start_slot_is_populated_in_every_shipped_release` is the tripwire
for the release where this changes; when it fails, the degraded path stops being theoretical.

### What this now supplies

- Every crypto hit carries `Location.address` alongside `Location.function` (measured on
  `docker.exe`: `crypto/ecdsa.init` at `0x6dad60`, `crypto/cipher.newCBC` at `0x696380`).
- `GoFunctionIndex.function_at(address)` — bisect over the sorted table — is available to
  any other producer holding a code address. `Location.function` is `None` on all 20,256
  evidence records today; this is the mechanism that changes that for Go artifacts.

Still out of scope, unchanged: `moduledata` and type recovery, and the go1.2 header format.

## Amended by 0015

`pclntab` is gc's name table; gccgo writes none. Its names are mangled ELF symbols and its
package list is `.go_export`, and both now reach the same package mapping through
`read_go_names`. See [0015](0015-gccgo-and-optimisation-levels.md).
