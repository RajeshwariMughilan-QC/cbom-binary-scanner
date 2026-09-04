# M5 — Software composition analysis: crypto-library fingerprinting + capability mapping

Source: `src/cbom_binary_scanner/_internal/composition/`. Identifies which third-party
crypto library (and, where possible, version) is present in a scanned artifact, then maps
that to which algorithms it implements — the highest-value correlation input the
architecture doc names (§9), and the input correlator rule 1 was blocked on (see
`docs/decisions/0005-correlator-scope.md` and
`docs/decisions/0007-composition-fingerprinting-scope.md` for the full design rationale).

## The fingerprint table (`library_profiles.py`)

Mirrors `x1/profiles.py`'s `DetectionProfile` pattern exactly: nine native `LibraryProfile`
entries (OpenSSL, BoringSSL, wolfSSL, libsodium, mbedTLS, Botan, LibTomCrypt, GnuTLS, NSS)
plus `BOUNCYCASTLE_PROFILE`, each citing its own real source. Two real signal shapes:

- **Full banners** (OpenSSL, mbedTLS, Botan, LibTomCrypt, BoringSSL's own name literal) —
  the library name and version compile into one literal; a version-pattern match alone is
  attributable.
- **Bare semver** (wolfSSL, libsodium, GnuTLS, NSS) — the version macro carries no
  library-name text, so a version-pattern match needs a corroborating `symbols` hit in the
  same scan window before being attributed (`LibraryProfile.bare_version = True` marks
  these five).

**Real corrections made against this project's own corpus fixtures during implementation**
(see ADR 0007 for the full account): BoringSSL's discriminator is the real, present
`"BoringSSL"` name literal, not the `OPENSSL_IS_BORINGSSL` preprocessor macro originally
proposed (which never appears in a compiled binary at all — it's a compile-time `#ifdef`
guard, not a linker symbol); and once real official Botan/LibTomCrypt/GnuTLS/NSS binaries
were fetched (see "Real fixtures" below), the scanner needed three more real-collision fixes
before it correctly picked each library's own version out of these production binaries —
GCC/clang toolchain comments, ELF symbol-versioning strings, and one coincidental
digit-and-dot byte run inside compiled machine code, all bare-semver-shaped and all capable
of sorting earlier in the file than the real version literal (see `scanner.py`'s own comments
and ADR 0007 for each one's exact confirmed bytes).

## The scanner (`scanner.py`)

`find_library_fingerprints(data) -> tuple[LibraryFingerprint, ...]` reuses
`native/api_markers.py`'s exact symbol-matching technique
(`symbol.encode("ascii") in data`, no new scanning mechanism) and
`dispatch/router.py`'s existing `_SCAN_WINDOW_BYTES` bound (never an unbounded regex scan).
BoringSSL is checked before OpenSSL so its discriminator can suppress a redundant OpenSSL
attribution for the same binary — BoringSSL is API-compatible with OpenSSL by design, so its
real symbol surface alone would otherwise also satisfy OpenSSL's symbol-only fallback.

Confidence reuses `evidence.py`'s existing `Confidence` enum — no new confidence type: a
version-string match is `HIGH`; a symbol-only match (or a bare-version match with no
corroborating symbol, which is discarded rather than reported) is `LOW`.

## BouncyCastle (`jvm_manifest.py`)

`find_bouncycastle_version(manifest_bytes) -> str | None` parses a real
`META-INF/MANIFEST.MF`'s `key: value\r\n` structure, including OSGi/JAR-spec folded
continuation lines (a physical line starting with a single space continues the previous
logical line), and looks up `Bundle-Version` specifically — confirmed by direct inspection
of the real, pinned `bcprov-jdk18on-1.78.1.jar` that this key (not `Implementation-Version`,
which is absent) carries the real version.

## Capability mapping (`capabilities.py`)

`capabilities_for(name, version) -> LibraryCapabilities` walks `LibraryProfile
.capability_cutovers` in ascending `version_floor` order, unioning `algorithms_added` for
every cutover the parsed version meets or exceeds. No semver dependency — the real cutover
set is a handful of hand-citable entries (OpenSSL 3.5.0; wolfSSL 5.7.4 and 5.8.0), so
tuple-of-int comparison is honest and sufficient. `resolved=False` — never a guessed
default — whenever `version` is `None` (a symbol-only fingerprint), unparseable, or the
library name isn't in the table.

## Pipeline wiring (`pipeline.py`)

`analyze_composition(data, artifact_path, containment_chain) -> CompositionResult` runs
both the native scanner and the BouncyCastle manifest lookup unconditionally over whatever
bytes are passed — a `.class` group's manifest bytes never contain a native version banner,
and a native binary never contains a `Bundle-Version:` line, so one function safely serves
both call sites: once per NATIVE-routed file (raw bytes), and once per MANAGED_JVM group
(its jar's sibling `META-INF/MANIFEST.MF` bytes, found via the same "look at siblings by
parent containment key" pattern `_expected_library_basenames` already uses for
native-delegation resolution).

Two new `CoverageFlag` members distinguish the strong and weak cases:
`LIBRARY_FINGERPRINT_RESOLVED` (a real version was found) and
`LIBRARY_PRESENCE_VERSION_UNKNOWN` (only a symbol marker, no attributable version) — the
same tiered-honesty pattern N2/N3 already established.

For each resolved fingerprint whose capability set is non-empty, `_promote_composition_hits`
emits a `SpecificAlgorithmTier.LIBRARY_DECLARED` `EvidenceRecord` per algorithm, with
`ProvidedBy(name=fingerprint.name, ecosystem=fingerprint.ecosystem,
version=fingerprint.version)` attached — the first real third-party version data
`ProvidedBy.version` has ever carried (`dotnet_metadata.py`'s one pre-existing call site
always leaves it at `""`).

## Correlator rule 1 (`correlator/constrain.py`)

`constrain_by_library_capability(assets, fingerprints)` downgrades a PQC-family
(`ML-KEM`/`ML-DSA`/`SLH-DSA`, recognized in either x1's specific-variant spelling —
`"ml-kem-768"` — or the capability table's family spelling — `"ML-KEM"`) asset's confidence
by exactly one step (`confidence.py`'s new `downgrade`, the same table-driven ordinal
`escalate` already uses) when a resolved fingerprint proves the library predates that
algorithm. Never removes the asset outright, and never touches it when every fingerprint is
unresolved or absent — "no evidence of absence is not evidence of absence." Applies
whole-scan rather than per-containment-chain, matching how `CryptographicAsset` already
aggregates (see `constrain.py`'s own docstring and ADR 0007 for the full reasoning). Wired
into `correlate()` immediately after `link_native_delegations`.

## Real fixtures and validation

Real compiled `.a` static libraries already in `corpus/build/` (built for M0/M3) gave
end-to-end coverage for five of nine native libraries with zero new builds: OpenSSL
(`openssl-3.3.2`, below the real 3.5.0 ML-KEM cutover), wolfSSL (`v5.7.4-stable`, exactly at
its real ML-KEM cutover — `test_pipeline.py`'s own end-to-end test scans this fixture
through the public `scan()` entry point and confirms a real `ProvidedBy.version == "5.7.4"`),
BoringSSL, libsodium, and mbedTLS (a real negative/"predates PQC" control).

The remaining four — Botan, LibTomCrypt, GnuTLS, NSS — now also have real fixtures, acquired
a different way: `corpus/scripts/fetch_deb_fixtures.py` downloads real, official, pre-built
Debian/Ubuntu `.deb` packages (pinned by exact filename and the `.deb`'s own SHA-256 — see
`corpus/deb_fixtures.py`), verifies each hash, and extracts the one real shared-library member
each package carries into `corpus/build/<name>/system-package/` — no Docker or local
compiler needed, since these are a Linux distribution's own build, not one this project
compiled itself. Testing the scanner against these four real binaries is what surfaced the
three collision fixes mentioned above (see ADR 0007 for the exact bytes and reasoning) —
exactly the kind of gap only a real fixture exposes, never a hand-built one.

BouncyCastle's real, pinned jar was downloaded from Maven Central and its manifest
independently re-verified this session, not copied from a citation without checking.

## What stays explicitly out of scope, and why

- **.NET third-party crypto NuGet fingerprinting.** BCL crypto is already covered by
  `dotnet_metadata.py`; NuGet packages are a distinct follow-up.
- **Rule 3 (downgrade on contradiction).** Still needs N5 (structural matching) to produce a
  genuinely conflicting claim — M5 supplies a *constraining* fact, not a *conflicting* one
  against N5's own output. Same reasoning as ADR 0005's original deferral.
- **PQC cutover versions for Botan/LibTomCrypt/GnuTLS/NSS/BouncyCastle.** None of these five
  have a confirmed, citable single-version PQC cutover — their `capability_cutovers` tuples
  are correctly empty, not guessed.
- **A semver library dependency.** The real cutover set is small enough that tuple-of-int
  comparison is honest and sufficient.
