# Dossier 0003 — Go `buildinfo`: exact dependency versions and the crypto policy a binary was built with

**Date:** 2026-09-26. **Status:** complete; built. **Verdict: build it.**
**Relation to 0002:** the same artifact class and the same blob neighbourhood —
`buildinfo` sits beside `pclntab` in every Go binary — but a different kind of evidence.
0002 recovers *what algorithms are linked in*. This recovers *which versions of what*, and
*which crypto defaults the build turned off*.
**Method:** format read from `debug/buildinfo` in the Go source, `GODEBUG` semantics from
`doc/godebug.md`, both then verified against the 16 real binaries from 0002's corpus.

## Why this is worth building — measured

Two findings, from two real production binaries, neither of which the scanner reports today.

### `kubectl.exe` — 83 dependencies with exact versions

```
github.com/Azure/go-ansiterm    v0.0.0-20230124172434-306776ec8161
github.com/blang/semver/v4      v4.0.0
github.com/cespare/xxhash/v2    v2.3.0
```

Exact module path plus exact version is the most actionable row a CBOM can carry: it maps
directly to advisories, with no matching heuristic in between. M5's composition
fingerprinting has to *infer* a version from banner strings and symbol sets, and
`LIBRARY_PRESENCE_VERSION_UNKNOWN` exists precisely because that often fails. Here the
artifact states it. Where both fire on the same library they corroborate; where M5 could
only say "present", this names the version.

### `docker.exe` — the crypto policy the build shipped with

```
go1.24.7
DefaultGODEBUG=...,rsa1024min=0,tls10server=1,tls3des=1,tlsmlkem=0,
                tlsrsakex=1,tlsunsafeekm=1,x509negativeserial=1,x509rsacrt=0,...
```

Decoded against `doc/godebug.md`, that is a shipped production binary which has:

| Setting | Meaning | Go version that changed the default |
|---|---|---|
| `tlsmlkem=0` | **X25519MLKEM768 post-quantum key exchange turned OFF** | 1.24 enabled it by default |
| `tls3des=1` | **3DES cipher suites restored** | 1.23 removed them |
| `tlsrsakex=1` | **RSA key exchange restored** — no forward secrecy | 1.22 removed it |
| `tls10server=1` | **TLS 1.0 accepted as a server** | 1.22 raised the floor to TLS 1.2 |
| `rsa1024min=0` | **RSA keys below 1024 bits accepted** | 1.24 imposed the minimum |
| `tlsunsafeekm=1` | ExportKeyingMaterial on connections without TLS 1.3 or EMS | 1.22 disabled it |
| `x509negativeserial=1` | Certificates with negative serial numbers accepted | 1.23 rejected them |
| `x509rsacrt=0` | RSA CRT parameters not validated on parse | 1.24 validates them |
| `x509usepolicies=0` | Certificate policies read from the legacy field | 1.24 switched the default |
| `randseednop=0` | `math/rand.Seed` restored to seeding the global generator | 1.24 made it a no-op |

Ten in total, as built and measured — the implementation found two more than this table
originally listed.

For a migration-assurance product this is close to the ideal finding. `tlsmlkem=0` is a
binary saying, in its own build metadata, that post-quantum key exchange is disabled — the
exact question the product exists to answer. And it is a **fact read off the artifact**,
not an inference from constants or instruction shapes, which puts it in the same
confidence class as M4's parsed certificate fields rather than with the heuristic tiers.

Note the direction of the claim. `DefaultGODEBUG` records the defaults *compiled in*,
which the toolchain sets from the main module's `go` directive in `go.mod`. So the honest
statement is "this build's defaults were pinned to older, weaker behaviour", not "a
developer deliberately re-enabled 3DES" — usually it is an old `go` directive, not a
decision. The finding is the same either way; the wording must not editorialise.

Three of these settings (`tls3des`, `tlsrsakex`, `tls10server`, `tlsunsafeekm`) are
documented for **removal in Go 1.27**, which makes them a migration deadline as well as a
weakness: those builds will not compile with the same behaviour once the escape hatch goes.

## Format — verified, and one hard boundary

From `debug/buildinfo/buildinfo.go`:

- Magic is `\xff Go buildinf:` — 14 bytes, and **16-byte aligned**. Alignment is part of
  the search: an unaligned occurrence is a false positive and the real one is found by
  continuing from the next aligned position. (This matters; the byte string appears in
  compiler test data.)
- A **32-byte header**: magic, then `ptrSize` at `+14`, `flags` at `+15`.
- `flags` bit `0x1` is endianness (`0` little, `1` big). Bit `0x2` is the encoding:
  `flagsVersionPtr` (`0`) before Go 1.18, `flagsVersionInl` (`2`) from 1.18.
- **Inline (1.18+):** two varint-length-prefixed strings immediately after the 32-byte
  header — the toolchain version, then the module info.
- **Pointer (pre-1.18):** the header instead holds `versPtr` and `modPtr`, *virtual
  addresses* of the two strings.
- Module info is wrapped in 16-byte sentinels; the stdlib validates with
  `len(mod) >= 33 && mod[len(mod)-17] == '\n'` and then strips 16 bytes from each end.

Measured across the 0002 corpus plus the two production binaries:

| Go version | Encoding | `dep` lines | `build` lines |
|---|---|--:|--:|
| 1.15.15, 1.16, 1.17.13 | **pointer** | — | — |
| 1.18.10 | inline | 0 | 0 |
| 1.19.13, 1.21.13, 1.23.4 | inline | 0 | 9 |
| `kubectl.exe` (1.23.6) | inline | **83** | 13 |
| `docker.exe` (1.24.7) | inline | 0 | 13 |

### The boundary: pointer encoding is out of scope, and reported

Following `versPtr`/`modPtr` means turning a virtual address into a file offset, which
needs ELF program headers or PE section headers — real work, for a format used only by Go
≤ 1.17 (1.17 left support in 2022). **Inline only.** A pointer-encoded binary yields the
encoding and pointer size but no version, no dependencies and no policy, and that is
recorded as a coverage flag rather than as "no findings". The 1.15/1.16/1.17 corpus
fixtures are exactly the regression test for that behaviour.

`docker.exe` having 0 `dep` lines is not a parse failure — it is a vendored build, and
vendored builds omit them. "Zero dependencies" and "dependencies not recorded" must not
collapse into the same claim.

## What we emit, and at what strength

- **Toolchain version** (`go1.24.7`) — pins which crypto standard library is compiled in,
  which is what makes stdlib advisories applicable. A fact, high confidence.
- **Each `dep` module + version** — library identity with an exact version. Should
  corroborate M5 where both fire, and stand alone where M5 could not resolve a version.
- **Security-relevant `DefaultGODEBUG` settings** — only those in the table above, decoded
  to a named, cited meaning. Anything unrecognised is ignored rather than guessed at; the
  `GODEBUG` namespace is large and mostly unrelated to crypto (`asynctimerchan`,
  `httpmuxgo121`, `winsymlink` …).
- **Not** the full `build` settings block. `-ldflags` frequently carries an embedded
  product version, and `CGO_ENABLED` is interesting for whether a native crypto library is
  linked — but neither is an algorithm claim, and scope creep here is how a crypto scanner
  turns into a general build-metadata dumper.

`GODEBUG` decoding must be a **table keyed on the setting name with the Go version and a
citation**, generated or hand-written but never inferred from the string: `tlsmlkem=0`
means "post-quantum off" only because `doc/godebug.md` says 1.24 turned it on by default.
Reading the digit without the table would invert the meaning of any setting whose default
is `1` (`x509keypairleaf`, `x509usepolicies`, `x509rsacrt`, `randseednop`).

## Acceptance gates

1. All 16 corpus binaries parse or refuse per the table above; the three pointer-encoded
   ones must yield a coverage flag, not silence.
2. `kubectl.exe` yields 83 dependencies with versions; `docker.exe` yields the ten
   security settings above with correct polarity — including that `x509rsacrt=0` and
   `tlsmlkem=0` weaken while `tls3des=1` weakens too. Polarity is per-setting, not
   per-digit, and that is the test. (`x509keypairleaf` is deliberately **not** in the
   table: Go 1.23 changing `tls.X509KeyPair` to populate `Leaf` is a behaviour change, not
   a crypto weakening, and including it would inflate the finding count with noise.)
3. The alignment check is exercised: an unaligned `\xff Go buildinf:` must not be accepted.
4. A non-Go binary yields nothing.
5. A vendored build (0 `dep` lines) is distinguishable from an unparsed one.

## Sources

- `debug/buildinfo/buildinfo.go` — https://go.dev/src/debug/buildinfo/buildinfo.go
  (magic, 16-byte alignment, 32-byte header, flag bits, sentinel validation)
- `doc/godebug.md` — https://github.com/golang/go/blob/master/doc/godebug.md
  (every setting in the table above, its Go version, its default and its removal version)
- Go backwards-compatibility mechanism — https://go.dev/doc/godebug
- `crypto/tls` defaults — https://go.dev/src/crypto/tls/defaults.go
- Dossier 0002 (`pclntab`) — the corpus these were measured against.
- Measured: `docker.exe` (go1.24.7), `kubectl.exe` (go1.23.6), and the 14 toolchain
  binaries from `corpus/scripts/fetch_go_fixtures.py`.

## Addendum — as built

Two things the implementation settled that the research above did not anticipate.

### An absence claim has no hypothesis shape, and the correlator hides it

`tlsmlkem=0` is the single most on-target finding in this dossier: a binary stating that
post-quantum key exchange is switched off. But the evidence schema has no way to say
"algorithm X is deliberately *not* available" — every `Hypothesis` variant asserts the
presence of something.

Emitting it as a `SpecificAlgorithm("ml-kem")` was the obvious move and is exactly wrong:
it would mint an `ml-kem` asset for a binary that disabled ML-KEM, reporting the opposite
of the truth. So settings split by direction, declared per entry in the table rather than
inferred:

- **Enables a weak algorithm** (`tls3des=1`, `tlsrsakex=1`, `tlssha1=1`) — the algorithm
  really is reachable, so it is an algorithm-presence claim and mints an asset.
- **Disables a strong one** (`tlsmlkem=0`, `tlskyber=0`) — an absence claim, emitted as
  `ProtocolConfig` only.

That exposes a second problem: `correlator/collapse.py` groups assets on
`(hypothesis type, hypothesis_name)`, and `hypothesis_name` for a `ProtocolConfig` is just
its `protocol_type`. So **every TLS config record in a scan collapses into one `tls`
asset**, keeping only the first record's hypothesis. The `tlsmlkem=0` record survives in
the evidence list but never surfaces as an asset of its own.

That is correct behaviour for M4's original use (one `java.security` file is one TLS
policy) and wrong for this one. Rather than special-case the correlator from a producer,
the coverage detail lists **every** non-default setting, so nothing is invisible while the
schema gap stands. Closing it properly needs either a negative/absence hypothesis or a
finer `hypothesis_name` for `ProtocolConfig`, and that is a correlator/schema decision,
not a Go-parser one.

### Scope boundary held

`build` settings beyond `DefaultGODEBUG` are not emitted. `-ldflags` usually carries an
embedded product version and `CGO_ENABLED` hints at a linked native crypto library, but
neither is an algorithm claim, and harvesting them is how a crypto scanner becomes a
general build-metadata dumper.

### Amended by 0015

A weak-enabling setting is reachable only where the code it governs is linked: the toolchain
stamps `tls3des=1` from the `go.mod` directive into a program that never handshakes and has no
3DES. Each table entry now names that code (`governs`), and a setting without it stays in the
coverage detail. See [0015](0015-gccgo-and-optimisation-levels.md).
