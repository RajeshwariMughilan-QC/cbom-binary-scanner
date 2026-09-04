# ADR 0007 — M5 composition/library fingerprinting: nine native libraries, real cutovers only, correlator rule 1 wired

**Date:** 2026-08-31
**Status:** Accepted

## Decision

M5 (`_internal/composition/`) is a narrow, from-scratch crypto-library fingerprinter — not
an integration of `cve-bin-tool`. It identifies nine native libraries (OpenSSL, BoringSSL,
wolfSSL, libsodium, mbedTLS, Botan, LibTomCrypt, GnuTLS, NSS) by version-string and/or
symbol-marker matching, plus BouncyCastle via its real JAR manifest key, then maps a
resolved version to the algorithms that version actually implements
(`capabilities_for()`). This closes the ADR 0005 gap: correlator rule 1 (constrain by
library version) is now wired (`correlator/constrain.py`), downgrading a PQC-family asset's
confidence by one step when a resolved fingerprint proves the library predates that
algorithm.

## Why build, not integrate `cve-bin-tool`

Investigated and rejected: GPL-3.0-or-later (this project is proprietary), CLI-only with no
stable Python API, requires system binaries (`file`/`strings`/`tar`/`unzip`/`rpm2cpio`/`ar`/
`cabextract`) this project's own extraction already implements natively, defaults to a live
network CVE-DB fetch (inconsistent with "zero import-time side effects, nothing live-fetched
at runtime" elsewhere in this codebase), and its 448 checkers cover almost nothing
cryptography-relevant. Its regexes were used only as a pointer to *which* library had a
viable fingerprinting signal, then re-derived clean-room from each library's own real
source/headers — nothing GPL-derived enters this codebase.

## Real ground truth surfaced two corrections to the original plan

This project's "verify against real ground truth, not paraphrase" standard (ADR 0006's own
WebFetch-summary correction is the precedent) caught two real mistakes during
implementation, both fixed against this project's own real corpus fixtures
(`corpus/build/`):

1. **BoringSSL's discriminator symbol doesn't exist in a compiled binary.**
   `OPENSSL_IS_BORINGSSL` is a C preprocessor macro (`include/openssl/is_boringssl.h`), used
   only in `#ifdef` guards — it is never emitted as a linker symbol or string. Confirmed by
   grepping the real `corpus/build/boringssl/gcc-O0/libcrypto.a`: nothing found. The real,
   present discriminator is the bare `"BoringSSL"` literal from the library's own
   `OpenSSL_version()`-style version-info string table (`"BoringSSL\0compiler: n/a\0built
   on: n/a\0platform: n/a\0..."`), confirmed present by direct byte inspection. The original
   compound literal (`"OpenSSL 1.1.1 (compatible; BoringSSL)"`) was not found in this real
   build either — kept as a secondary candidate pattern, not the load-bearing discriminator.

2. **A naive "first regex match in the scan window" misattributes a compiled library's
   version.** Every gcc/clang toolchain stamps a bare-semver-shaped compiler-identification
   comment into the object files it produces (`"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04.3)
   11.4.0"`), and this text sorts *earlier* in the file than the real library version
   literal in both `corpus/build/wolfssl/gcc-O0/libwolfssl.a` (real version `5.7.4`) and
   `corpus/build/libsodium/gcc-O0/libsodium.a` (real version `1.0.20`). Fixed by filtering
   any match preceded by a `"GCC:"`/`"clang version"` marker within a short lookback window
   (`scanner.py`'s `_is_toolchain_comment_noise`) — verified this correctly rejects the
   compiler stamp while still matching the real library version, against the real fixtures
   above.

Also corrected: NSS's real cited macro value (`NSS_VERSION "3.125"`) is genuinely
two-component, unlike every other bare-version library in this table (wolfSSL/libsodium/
GnuTLS all cite a real three-component X.Y.Z) — the NSS-specific pattern and the shared
semver-extraction regex were both adjusted to accept an optional third component rather than
requiring it, so a real NSS version string isn't silently dropped.

**Three more real corrections, found only after fetching real Botan/LibTomCrypt/GnuTLS/NSS
binaries** (see "Real fixtures used" below for how) — each one a genuine collision this
scanner's regex-based approach could not have anticipated without testing against real,
messy, production binary content:

3. **ELF symbol-versioning strings collide with the bare-semver pattern.** Every symbol a
   real linked `.so` exports with a version (`.gnu.version_d`/`.gnu.version_r`) is stored as a
   literal `"LIBNAME_X.Y[.Z]"` string — confirmed present in both real fixtures: GnuTLS's own
   build carries `"GLIBC_2.34"`, `"IDN2_0.0.0"`, `"HOGWEED_6"`; NSS's carries `"NSS_3.2"`,
   `"NSS_3.2.1"`, `"NSS_3.3"`, and dozens more. Every one of these is bare-semver-shaped once
   its name prefix is ignored, and several sort earlier in the file than the real
   `GNUTLS_VERSION`/`NSS_VERSION` literal — a naive "first match after toolchain-comment
   filtering" reported `"0.0.0"` (from `"IDN2_0.0.0"`) or `"3.2"` (from `"NSS_3.2""`) as the
   library's own version. Fixed: a genuine standalone version literal is its own separate
   NUL-terminated string, so the byte immediately before it is always NUL (or window-start);
   a `"LIBNAME_X.Y.Z"` string's numeric part is always preceded by an identifier character
   from its name prefix, never NUL. Rejecting any match preceded by a letter/digit/underscore/
   dot (`scanner.py`'s `_is_symbol_version_suffix`) discards every real decoy while still
   matching the real literals.
4. **A coincidental digit-and-dot byte run inside compiled machine code.** A handful of
   x86-64 instruction-encoding bytes in the real GnuTLS `.so` happen to spell out `"1.3.6.1."`
   (confirmed by direct inspection: it sits between opcode bytes `H\xb8` and `H9\x03u\xd4`,
   nowhere near any string table — almost certainly an inlined OID-prefix comparison's
   immediate operands). This byte run is preceded by a non-identifier byte (`0xb8`), so fix 3
   above doesn't catch it; what does distinguish it is what follows: real machine code bytes
   include values that never appear in printable text (`\x03`, `\xd4`, ...), while every real
   version literal's trailing text (up to its own NUL, however far away — LibTomCrypt's real
   `"LibTomCrypt 1.18.2 (www.libtom.net)\n"` has over twenty characters of real text after the
   version digits, not an immediate NUL) is printable ASCII/whitespace throughout. Fixed:
   `scanner.py`'s `_is_followed_by_binary_noise` rejects a match if a short lookahead (up to
   the next NUL) contains any non-printable byte.
5. **Two distinct, equally "standalone" bare-semver strings can both be real.** The real
   GnuTLS `.so` embeds `"0.3.4"` (confirmed: sits inside a debug string referencing "Using %s
   buffer allocator...", almost certainly some other embedded library's version text, not
   GnuTLS's own) immediately followed by `"3.8.13"` (GnuTLS's real `GNUTLS_VERSION`) — neither
   fix 3 nor fix 4 can tell these apart, since both are genuinely standalone, NUL-delimited,
   printable-only strings. What does discriminate them: `"3.8.13"` also appears a second time
   elsewhere in the file, within ~64 KB of real occurrences of
   `gnutls_global_init`/`gnutls_certificate_allocate_credentials`; `"0.3.4"` appears only once,
   nowhere near any cited symbol occurrence. Fixed:
   `scanner.py`'s `_closest_candidate_to_any_symbol` scores every surviving candidate by its
   distance to the *nearest* occurrence of any corroborating symbol (not merely "is any symbol
   present anywhere in the window", which both candidates satisfy) and keeps the closest one —
   for a bare-version profile with multiple valid candidates, proximity to a real symbol
   occurrence is the tie-breaker.

## Two real signal shapes, not one

**Full banners** (OpenSSL, mbedTLS, Botan, LibTomCrypt, BoringSSL's own name literal) compile
the library name and version into one literal — a version-pattern match alone is
attributable. **Bare semver** (wolfSSL, libsodium, GnuTLS, NSS) compile only `X.Y.Z` with no
library-name text — a version-pattern match needs a corroborating `symbols` hit in the same
scan window before being attributed, or it's discarded (proven directly against real
fixtures: wolfSSL's `.a` also contains bare-semver-shaped strings — `11.4.0`, `22.04.3` —
that are not wolfSSL's version at all).

## What's in scope, and what's correctly left empty

**In scope:** nine native profiles plus BouncyCastle; the version-to-capability cutover
table for the real, hand-citable cutovers only (OpenSSL 3.5.0: ML-KEM/ML-DSA/SLH-DSA;
wolfSSL 5.7.4: ML-KEM; wolfSSL 5.8.0: hybrid PQC/classical TLS key exchange); wiring into
`EvidenceRecord.provided_by` (populating `.version` with real data for the first time —
`dotnet_metadata.py`'s one pre-existing call site leaves it at `""`); correlator rule 1.

**Correctly left empty, not guessed:**

- BoringSSL, libsodium, mbedTLS, Botan, LibTomCrypt, GnuTLS, NSS all have
  `capability_cutovers = ()`. BoringSSL and libsodium's real PQC support exists but isn't
  modeled by a version-floor mechanism (BoringSSL has no independent version number at all;
  libsodium's cutover is resolved by symbol presence — `crypto_kem_mlkem768_keypair` — not a
  version number, a genuinely different signal shape this phase's `CapabilityCutover` type
  doesn't represent). The other five have no PQC support as of the versions checked, or
  (Botan) only experimental-module-gated support with no clean version boundary.
- BouncyCastle's `capability_cutovers` is also empty — its PQC support is API-surface, not a
  single cutover version, same "leave empty rather than guess" rule M8 already established
  for algorithm families with no CycloneDX registry slot.
- Rule 3 (downgrade on contradiction) is still not implemented — it needs N5 (structural
  matching) to produce a genuinely conflicting claim, which doesn't exist yet. Same reasoning
  as ADR 0005's original deferral.
- .NET third-party crypto NuGet fingerprinting is out of scope — the BCL crypto path is
  already covered by `dotnet_metadata.py`; NuGet packages are a distinct follow-up.
- A semver library dependency was deliberately not added — the real cutover set is a
  handful of hand-citable entries, so tuple-of-int comparison (`capabilities.py`) is honest
  and sufficient.

## Rule 1's scope is whole-scan, not per-containment-chain

The architecture doc's own phrasing for rule 1 talks about constraining a finding against a
library found "in the same containment chain". `CryptographicAsset` is already a
whole-artifact aggregate by construction (`collapse.py` groups by `(hypothesis type, name)`
across every occurrence in the scan, not per file), and no other correlator rule threads
per-containment scoping through its signature either (`link.py`'s rule 4 is the one
exception, and it works by re-parsing `CoverageRecord.detail` strings for exactly that
reason — a different problem shape). `constrain_by_library_capability(assets, fingerprints)`
therefore applies whole-scan: if any resolved fingerprint anywhere in the artifact
contradicts a PQC-family asset, that asset is downgraded. This is a deliberate scope
simplification, not an oversight — see `constrain.py`'s own docstring for the full
reasoning, and revisit if a real fixture bundling two different versions of the same
PQC-family library is ever found.

## Real fixtures used, and where a hand-built literal was the honest fallback

Real compiled `.a` static libraries already in `corpus/build/` gave end-to-end coverage for
five of nine native libraries with zero new builds: OpenSSL (`openssl-3.3.2`, below the real
3.5.0 ML-KEM cutover), wolfSSL (`v5.7.4-stable`, exactly at its real ML-KEM cutover),
BoringSSL, libsodium, and mbedTLS (a real negative/"predates PQC" control). The "other side"
of the OpenSSL and wolfSSL cutovers (3.5.0 and 5.7.3, respectively) has no real compiled
fixture in this corpus — proven instead via a pure regex-level unit test against the exact
confirmed real literal (`"OpenSSL 3.5.0 8 Apr 2025"`) or a hand-built byte string carrying a
real cited symbol name for the bare-version case (wolfSSL 5.7.3), never an invented
plausible-looking string.

Botan, LibTomCrypt, GnuTLS, and NSS now also have real fixtures — acquired a different way
than the first five, once it became clear Docker wasn't available in this environment and no
local gcc/clang toolchain exists either (confirmed directly, not assumed). Rather than fall
back to hand-built literals for all four, `corpus/deb_fixtures.py` +
`corpus/scripts/fetch_deb_fixtures.py` download real, official, pre-built Debian/Ubuntu
binary packages — a different but equally real provenance ("a Linux distribution's own build,
pinned by exact package filename and the `.deb` file's own SHA-256", vs. `recipes.py`'s "we
compiled this from pinned source") — verify each `.deb`'s SHA-256, and extract the one real
shared-library member each carries: `libbotan-2-19_2.19.5+dfsg-4_amd64.deb` (Botan 2.19.5,
Debian), `libtomcrypt1_1.18.2+dfsg-7build2_amd64.deb` (LibTomCrypt 1.18.2, Ubuntu),
`libgnutls30t64_3.8.13-1_amd64.deb` (GnuTLS 3.8.13, Debian trixie), `libnss3_3.127-1_amd64.deb`
(NSS 3.127, Debian). Testing the scanner against these four real binaries — not hand-built
literals — is what surfaced collisions 3-5 above; a hand-built fixture, by construction, never
would have.

Botan's real `.so` is large enough (6 MB, unstripped — no `strip` tool was available in this
environment either) that its actual `"Botan 2.19.5"` banner sits past `_SCAN_WINDOW_BYTES`
(confirmed by direct offset inspection: banner at 4903576, symbol at 294909) — the same
honest degrade this project's own unstripped OpenSSL fixture already demonstrates: symbol-only,
LOW confidence, no invented version (see `test_real_botan_fixture_falls_back_to_symbol_only_beyond_the_window`).
The hand-built literal tests for all four libraries stay in `test_scanner.py` alongside the
real-fixture ones — they still add value, documenting each exact confirmed literal shape in
isolation from a real binary's surrounding noise.

`corpus/recipes.py` still carries the real `LibraryRecipe` entries for Botan and LibTomCrypt
added earlier in this phase (real repo URLs, pinned tags, real build commands) — unused now
that the `.deb`-based fixtures cover both, but left in place as a natural path to a
from-source build later if one is ever needed (e.g. a non-Linux-distro-packaged version, or a
FFI-enabled Botan build tuned differently from Debian's own).

BouncyCastle: the real, pinned `bcprov-jdk18on-1.78.1.jar` was downloaded from Maven Central
this session and its real `META-INF/MANIFEST.MF` extracted and independently re-verified
(not just copied from this plan's own citation) — confirmed `Bundle-Version: 1.78.1` present,
`Implementation-Version` absent. Only the manifest (~750 KB of real text) is committed as a
fixture, not the ~8 MB jar.

## See also

- [0005 — Correlator (M7) scope](0005-correlator-scope.md) — the original deferral this ADR
  closes for rule 1.
- `docs/composition-fingerprinting.md` — the module-level reference for `_internal/composition/`.
