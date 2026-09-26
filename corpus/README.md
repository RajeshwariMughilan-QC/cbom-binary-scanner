# Evaluation corpus

Real compiled artifacts back every parser/detector test in this project — no mocked byte
streams for anything that parses untrusted binary input. This directory builds that
corpus, reproducibly, inside Docker (this dev machine has neither `gcc` nor `clang`
installed on the host — see `docs/decisions/0003-engineering-standards.md`).

## What gets built

Five crypto libraries (`corpus/recipes.py`) x two compilers (gcc, clang) x four
optimisation levels (`-O0`-`-O3`), unstripped and stripped, plus Kotlin fixtures
exercising the `Intrinsics.checkNotNullParameter` adjacency-breaking pattern
(`corpus/fixtures/kotlin/`).

**Botan and LibTomCrypt recipes exist in `corpus/recipes.py` (added for M5 — see
`docs/decisions/0007-composition-fingerprinting-scope.md`) but have not yet been run
through an actual build this phase** — real repo URLs and pinned release tags, untested.
M5's own tests use hand-built byte fixtures for these two libraries in the meantime,
documented as a stated limitation, not a silent gap. Running `make corpus` (or a
targeted invocation naming just these two) is the natural way to close this later.

**OLLVM-obfuscated and XOR-obfuscated-constant variants are Phase 0b, not built by this
script yet** — see `docs/decisions/0003-engineering-standards.md` for why they're
deferred (a patched LLVM/Clang toolchain build, not a package install).

## Running it

```bash
make corpus-smoke   # libsodium only, gcc -O2 — proves the mechanism works, minutes not hours
make corpus         # full matrix — long-running, OpenSSL/BoringSSL dominate; CI/dedicated-run scope
```

Both targets build the Docker image from `corpus/Dockerfile`, run the build inside it
(source is `git clone`d fresh each run, from the pinned refs in `corpus/recipes.py` — the
corpus is never built from a locally-cached, possibly-modified checkout), and finish by
running `corpus/scripts/validate_corpus.py` on the host, which re-hashes every artifact
against the manifest.

## Honesty, not silent gaps

If a library fails to build for a given compiler/opt-level combination (a real
possibility — recipes pin specific refs but toolchain compatibility across gcc/clang
versions still varies), the build **does not fail silently and does not fail the whole
run**. It's recorded in `manifest.json`'s `skipped` list and printed at the end of the
build. `validate_corpus.py` treats a non-empty `skipped` list as a hard failure unless
`--allow-partial` is passed — so a full `make corpus` run genuinely means the full matrix
built, and a smoke-test run is explicit about being partial. This mirrors the honesty
contract the scanner itself is held to (see `cbom-scanner-development-context.md` §2.1) —
the same standard applies to the tooling that backs its tests.

## Adding a sixth library

Add a `LibraryRecipe` to `corpus/recipes.py`: clone URL, a pinned tag/commit (never a
branch — the corpus must be reproducible), a build command template, and a glob matching
the built static-library artifact. See the existing recipes for the pattern; the comment on
each explains its build system's quirk (autotools vs CMake CFLAGS override behaviour).

## System-package fixtures (no Docker/compiler needed)

`corpus/deb_fixtures.py` + `corpus/scripts/fetch_deb_fixtures.py` are a second, lighter-weight
way to get a real compiled artifact for a library, used by M5
(`_internal/composition/`) for Botan, LibTomCrypt, GnuTLS, and NSS: rather than compiling
from source, download a real, official, pre-built Debian/Ubuntu binary package, verify it
against a pinned SHA-256 (the same reproducibility guarantee `LibraryRecipe.ref` gives a
git-cloned build, applied to a downloaded artifact instead), and extract the one real shared
library it carries:

```bash
python corpus/scripts/fetch_deb_fixtures.py   # writes corpus/build/<name>/system-package/
```

Prefer this over a `LibraryRecipe` when a library's from-source build has a heavy dependency
chain (GnuTLS needs nettle/gmp; NSS needs NSPR and its own `build.sh`) or a Docker/compiler
toolchain isn't available — a real official package is still a real compiled artifact, just
from a different, equally legitimate provenance. Add a new `DebFixture` to
`corpus/deb_fixtures.py` (package URL, the `.deb`'s own SHA-256, the real `.so` member's path
inside `data.tar`, and the version it's confirmed to contain) to add another library this way.

## Output

`corpus/build/<library>/<compiler>-<optlevel>/` — each directory holds the unstripped
artifact and a `.stripped` copy. `corpus/build/manifest.json` records every built (and
skipped) combination with its SHA-256, so tests can pin against a specific artifact by
hash rather than a mutable path. `corpus/build/` is git-ignored — it's a build output, not
a committed binary blob.

## Go fixtures (`scripts/fetch_go_fixtures.py`)

Separate from the recipe matrix, for the same reason the Kotlin fixtures are: the recipe
model is compiler x optimisation-level over C libraries built from pinned source, and what
`native/go_pclntab.py` needs is a **Go toolchain version** axis — the `pclntab` header
layout changed at Go 1.2, 1.16, 1.18 and 1.20.

Rather than build a Go program seven times (seven toolchains, seven containers), this
downloads the official Go release tarballs and keeps their own `go` and `gofmt` binaries:
each is compiled by the release that ships it, so it is ground truth for that version's
format with no build step and no Go toolchain on the host. Every tarball is verified
against the SHA-256 published by `go.dev/dl`; a mismatch aborts.

    python3 corpus/scripts/fetch_go_fixtures.py corpus/build/go

~816 MB downloaded, ~40 MB retained, into gitignored `corpus/build/go/` plus a manifest.
Tests that consume it skip when it is absent.
