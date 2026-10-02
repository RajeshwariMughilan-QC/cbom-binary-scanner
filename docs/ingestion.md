# Ingestion & format dispatch (Phase 2)

Covers M0 (bounded recursive extraction, containment tracking, dedup) and M1 (format
identification and routing) from the architecture doc. Source:
`src/cbom_binary_scanner/_internal/ingest/` and `_internal/dispatch/`.

## Containment model

`ContainmentChain` (`ingest/containment.py`) is a typed, immutable sequence of names from
the top-level input down to a specific file, rendering the same way the architecture doc's
own example does: `app.jar!/BOOT-INF/lib/bcprov.jar!/AESEngine.class`. It's a first-class
type — not a string assembled ad hoc per format, the way QDrishti does it today implicitly
via nested function calls — so the correlator (Phase 6) can query provenance directly (e.g.
resolving a native-delegation task to the specific `.so` file in the same containment
chain, architecture doc §11 correlation rule 4).

## Extraction: what's in scope, and what isn't

**In scope, real and tested:** zip-family archives (jar/war/ear/aar/zip, and by extension
apk/appx/msix/nupkg, which are all zip containers), tar-family archives (tar/tar.gz/tgz),
recursively, with bounded depth/size/file-count and zip-slip made structurally
unreachable (not just validated against — see `extract.py`'s module docstring for why).

**Added in the M0 hardening pass (post-Phase-6), closing what Phase 2 deliberately
deferred:**
- **`.deb` package payload extraction** — a real minimal Unix `ar` reader (there is no
  stdlib support for the format), disambiguated from a genuine static library (`.a`) by
  checking the first `ar` member's name (`debian-binary`, always, for a real `.deb`;
  never that for a real `.a` — confirmed directly against the Phase 0 corpus's
  `libsodium.a`). `control.tar.*`/`data.tar.*` members feed back into the existing tar
  extractor; a `.zst`-compressed member is decompressed via the new optional
  `zstandard` dependency in bounded chunks (never fully materializing an unbounded
  expansion from a small malicious `.zst`, the same "validate before decompressing"
  principle every other extractor here follows), degrading to
  `CoverageFlag.DEB_ZSTD_UNSUPPORTED` if `zstandard` isn't installed — closing a gap
  QDrishti itself never closed (per ADR 0002, `zstandard` was an already-declared but
  unused dependency there). This was a real, live bug, not a missing nice-to-have: a
  `.deb` file hit `router.py`'s `_AR_MAGIC` branch and got routed straight to native
  binary analysis before this fix, never reaching its actual payload.
- **RPM (`.rpm`) payload parsing**, via the new optional `rpmfile` dependency (RPM lead
  magic `\xed\xab\xee\xdb`), degrading to `CoverageFlag.RPM_LIB_MISSING` when absent.
- **ISO 9660 image extraction**, via the new optional `pycdlib` dependency. ISO 9660's
  magic (`CD001`) sits at a fixed offset (32769 — the Primary Volume Descriptor), not
  file offset 0 like every other format here, so its detection check reads there
  specifically. Degrades to `CoverageFlag.ISO_LIB_MISSING` when `pycdlib` isn't
  installed. **A real, subtle ordering bug was caught building this**: Python's
  `tarfile.is_tarfile()` false-positived on a real ISO fixture (its ustar-header check
  is lenient enough to occasionally match unrelated binary structure), silently
  misrouting every ISO to the tar extractor and producing corrupted zero-byte output.
  Fixed by checking the more specific formats (zip/zstd/ar-as-deb/rpm/iso) before the
  generic, looser `tarfile.is_tarfile` check, not after.
- **Container image (Docker/OCI) identification**, tagging `CoverageFlag.CONTAINER_IMAGE`
  when a top-level tar's members include `manifest.json` (Docker `save` format) or
  `index.json`+`oci-layout` (OCI layout) — verified against a real `docker save
  hello-world:latest` output.
- **Layer merging** (added 2026-09-30). Every layer is still extracted and scanned, then
  each image is reduced to the filesystem it runs with. Layer order comes only from the
  image's metadata — `manifest.json` "Layers", or OCI `index.json` → manifest blob →
  "layers" — never from tar member order. Whiteouts (`.wh.<name>`, opaque `.wh..wh..opq`)
  remove full paths from *lower* layers only; a higher-layer file replaces a lower copy.
  Removed content is counted in `CoverageFlag.LAYER_CONTENT_SUPPRESSED` with example paths,
  because it still ships inside the image tarball. An archive holding several images, a
  multi-platform OCI index, or a plain tar that merely contains `.wh.` names is left
  unmerged: there is no single filesystem to report.
- **Cheap identification tags for formats that already extracted**: a `.nuspec` member
  tags `CoverageFlag.NUGET_PACKAGE`; an `AppxManifest.xml` member tags
  `CoverageFlag.APP_PACKAGE`; a top-level tar that isn't a container image gets
  `CoverageFlag.RELEASE_ARCHIVE` (QDrishti's "non-container release tar bundle"
  category). No new extraction path for any of these — NuGet/APPX/MSIX are already zip
  containers the existing extractor already opens.

The `pycdlib`/`rpmfile`/`zstandard` dependencies live in a new `archives` extras group
(`pip install cbom-binary-scanner[archives]`) — the core package still requires none of
them, consistent with "optional dependency degrades loudly" being a standing project
principle rather than a new one.

**Still explicitly out of scope:** Android ODEX (see the routing gaps below), and merging
archives with several images or multi-platform indexes (noted above).

## Routing: the exception table, made executable

`dispatch/router.py`'s `route()` identifies a file by content (magic bytes and, for PE,
real structural parsing — see below), never by extension, and returns a **work plan**: a
list of analyzer targets, since several cases legitimately need more than one.

| Case | How it's decided |
|---|---|
| Java classfile vs. Mach-O fat binary (both start `CAFEBABE`) | QDrishti's proven heuristic, carried forward exactly: the big-endian u32 at offset 4 is checked as a plausible Mach-O fat-arch count (1-30); if plausible, it's Mach-O, otherwise a Java classfile's minor/major version fields. |
| WebAssembly | Routed to the native family per the architecture doc's explicit instruction (§5) — it contains compiled C/C++/Rust; the stack-VM shape is misleading. |
| Android OAT | `oat\n` magic routes to native, not the managed/Android lens — it's AOT-compiled native code (architecture doc §10). |
| Android DEX (Dalvik bytecode) | `dex\n` magic (visually similar to but distinct from OAT's `oat\n` — verified distinguishable by a direct negative-control test) routes to `AnalyzerTarget.MANAGED_DEX`, analysed by `managed/dex_resolver.py` on top of `androguard` (gap-closure roadmap Phase 1). Not routed to `NATIVE`: Dalvik bytecode isn't machine code, so the ELF/PE/Mach-O parsers would silently produce a dishonestly "clean" `NATIVE_NO_CRYPTO_RESOLVED` instead of real evidence. Routing is unconditional — it does **not** depend on whether the optional `android` extra is installed; when `androguard` is absent the analyzer emits `CoverageFlag.ANDROID_LIB_MISSING` at analysis time rather than the router silently declining to route, so a work plan is correct on any host and degrades honestly only where the degradation actually happens. Originally found as an M1 hardening gap: an APK's `classes.dex` (present in every Android app) fell to `UNRECOGNIZED_FORMAT` once its outer zip was extracted, because no DEX magic check existed at all — the same class of bug as the M0 `.deb` misrouting. |
| .NET managed vs. native vs. mixed-mode | **Real structural parsing**, not a heuristic — `dispatch/pe.py`'s `classify_pe()` locates the CLR (COM_DESCRIPTOR) data directory, translates its RVA to a file offset via the section table, and reads the COR20 header's `Flags` field to check `COMIMAGE_FLAGS_ILONLY`. No CLR header → native (covers GraalVM-native-image-style and .NET NativeAOT output, which genuinely ship no CLR metadata — confirmed against this machine's own NativeAOT-adjacent toolchain being dotnet 8, which supports `PublishAot`). CLR header + `ILONLY` set → pure managed. CLR header present but `ILONLY` unset → **mixed**, and the work plan includes both `MANAGED_DOTNET` and `NATIVE` targets, per the architecture doc's explicit "split it and send both ways" instruction (§5). |
| Go / Rust / GraalVM native-image | **Best-effort marker-string heuristics only** (`RuntimeHint`, never used for routing itself — a file is always routed to `NATIVE` regardless of whether a marker is found). A miss just means the generic native path runs instead of a specialised one later (e.g. Go buildinfo recovery in Phase 3+); it never drops a file from the work plan. |

### Known gaps in the routing table, honestly scoped

- **Android ODEX** is not detected — unlike OAT, ODEX has multiple format variants across
  Android versions and no single reliable magic-byte check; the architecture doc itself
  flags this as needing real fixture-testing time, which requires Android SDK/NDK
  artifacts this environment doesn't have. Backlog, not silently wrong (an ODEX file
  simply won't match any router branch today and will surface as `UNRECOGNIZED_FORMAT`,
  which is honest, not a misroute).
- **.NET NativeAOT-specific marker detection** doesn't exist as a distinct signal — but
  this doesn't cause a misroute, because NativeAOT output has no CLR header and therefore
  already, correctly, routes to `NATIVE` via the structural check above. A dedicated
  marker would only add metadata (e.g. "this native binary specifically came from
  NativeAOT publish"), which is a nice-to-have for later analysis phases, not a routing
  correctness gap. **A real NativeAOT build was attempted during the M1 hardening pass**
  (`dotnet publish -p:PublishAot=true`) and failed on this machine for a concrete,
  documented reason — no MSVC/C++ linker toolchain (`vswhere.exe`/`link.exe`) available —
  confirming rather than newly discovering this gap.
- **GraalVM native-image marker** (`b"com.oracle.svm" in data or b"org.graalvm" in data`)
  matches GraalVM's own well-documented SubstrateVM package-prefix convention but remains
  unverified against a real GraalVM-compiled binary — provisioning the GraalVM SDK +
  `native-image` component was judged too heavy for a routing-unaffected, hint-only
  verification (same reasoning as the Mach-O-parser gap: no macOS toolchain available).
- **Rust marker heuristic** (`b"rustc" in data and b".rs" in data`) — **verified during the
  M1 hardening pass** against a real, optimized (`rustc -O --crate-type=cdylib`) shared
  library built via Docker (`tests/fixtures/native/libtestrust_x86_64.so`); the heuristic
  fires correctly. Previously untested — the Phase 0 corpus doesn't include a Rust library
  (it's five C libraries; see `corpus/recipes.py`) — this closes that verification gap
  without needing the corpus itself to grow.

## Testing note: real fixtures where they're free, hand-built structures where a
## toolchain genuinely isn't available

Zip/tar extraction tests use real archives built with stdlib `zipfile`/`tarfile` at test
time. `classify_pe()`'s tests use hand-built, byte-exact minimal PE structures — this
environment has `dotnet` (confirmed: SDK 8.0.400) but no MSVC/C++/CLI toolchain, which is
specifically what's needed to produce a genuine *mixed-mode* assembly to test the one case
that matters most here. Hand-building all three cases (native/managed/mixed) the same way
keeps the tests consistent and proves the parser's own offset arithmetic directly, which
is standard practice for exact binary-format field testing. One router test uses this
machine's own `python.exe` as a zero-setup real native-PE fixture. A real
`dotnet build`-produced managed assembly and a real MSVC-produced mixed-mode one are a
documented gap to close once that toolchain is available (e.g. in CI on a Windows runner
with Visual Studio Build Tools installed).
