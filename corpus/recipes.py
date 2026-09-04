"""Build recipes for the evaluation corpus's crypto libraries.

Each recipe is deliberately plain data (clone URL, pinned ref, and a shell
command template) rather than a class hierarchy — five libraries with five
different build systems don't share enough behaviour to justify an
abstraction, and a flat template is easier to audit and extend than a
framework. See corpus/README.md for how to add a sixth library.

Placeholders available in ``build_cmd``: {cc} (compiler binary), {cflags},
{src} (checked-out source dir), {jobs} (parallel build jobs).

``artifact_glob`` is a glob (relative to ``src``) matching the built
shared-library artifact(s) to collect after ``build_cmd`` runs.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LibraryRecipe:
    name: str
    repo_url: str
    ref: str  # a tag or commit — pinned so the corpus is reproducible
    build_cmd: str
    artifact_glob: str
    notes: str = ""


RECIPES: tuple[LibraryRecipe, ...] = (
    LibraryRecipe(
        name="libsodium",
        repo_url="https://github.com/jedisct1/libsodium.git",
        ref="1.0.20-RELEASE",
        build_cmd=(
            "./autogen.sh -s && "
            'CC={cc} CFLAGS="{cflags}" ./configure --disable-shared --enable-static && '
            "make -j{jobs}"
        ),
        artifact_glob="src/libsodium/.libs/libsodium.a",
        notes="Autotools; user CFLAGS override configure's own -O default.",
    ),
    LibraryRecipe(
        name="mbedtls",
        repo_url="https://github.com/Mbed-TLS/mbedtls.git",
        ref="v3.6.2",
        build_cmd=(
            "git submodule update --init --depth 1 && "
            "mkdir -p _build && cd _build && "
            'cmake -G Ninja -DCMAKE_C_COMPILER={cc} -DCMAKE_C_FLAGS="{cflags}" '
            "-DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF .. && "
            "ninja"
        ),
        artifact_glob="_build/library/libmbedcrypto.a",
        notes="CMake; CMAKE_C_FLAGS is appended unconditionally regardless of build type.",
    ),
    LibraryRecipe(
        name="wolfssl",
        repo_url="https://github.com/wolfSSL/wolfssl.git",
        ref="v5.7.4-stable",
        build_cmd=(
            "./autogen.sh && "
            'CC={cc} CFLAGS="{cflags}" ./configure --enable-static --disable-shared && '
            "make -j{jobs}"
        ),
        artifact_glob="src/.libs/libwolfssl.a",
        notes="Autotools, same override mechanism as libsodium.",
    ),
    LibraryRecipe(
        name="boringssl",
        repo_url="https://boringssl.googlesource.com/boringssl",
        # Corrected during Step 1 of the gap-closure pass: the originally-planned
        # "main-with-bazel" branch has no CMakeLists.txt at all (it's Bazel-only,
        # confirmed by an actual failed build attempt: "CMake Error: the source
        # directory does not appear to contain CMakeLists.txt"). `main` is the
        # real CMake-buildable branch. Still no stable release tags upstream, so
        # pinned to a specific commit (resolved from `refs/heads/main` at the time
        # this was fixed) rather than a moving branch name, for reproducibility.
        ref="533902fb2e8fd0586db7d58879d697721726605a",
        build_cmd=(
            "mkdir -p _build && cd _build && "
            "cmake -GNinja -DCMAKE_C_COMPILER={cc} -DCMAKE_CXX_COMPILER={cc} "
            '-DCMAKE_C_FLAGS="{cflags}" -DBUILD_TESTING=OFF .. && ninja crypto'
        ),
        artifact_glob="_build/libcrypto.a",
        notes=(
            "Pinned to a commit, not a branch, since BoringSSL has no release tags. "
            "-DBUILD_TESTING=OFF is required, not cosmetic: without it, CMake's "
            "configure step walks into third_party/benchmark (Google Benchmark, "
            "used only by BoringSSL's own test suite, irrelevant to building "
            "libcrypto) and fails there on regex-backend detection in a minimal "
            "container — confirmed by an actual failed build attempt."
        ),
    ),
    LibraryRecipe(
        name="openssl",
        repo_url="https://github.com/openssl/openssl.git",
        ref="openssl-3.3.2",
        build_cmd=(
            "CC={cc} ./Configure linux-x86_64 no-shared no-tests "
            '-DCFLAGS="{cflags}" && '
            "make -j{jobs} build_libs"
        ),
        artifact_glob="libcrypto.a",
        notes=(
            "OpenSSL's Configure is perl-based and slowest to build of the five; "
            "expect this recipe to dominate full-matrix build time."
        ),
    ),
    # Added for M5 (composition/library fingerprinting, see
    # docs/decisions/0007-composition-fingerprinting-scope.md) — real repo URL and a
    # real, current release tag, but NOT yet run through an actual `make corpus`
    # build this phase (out of that pass's time budget, not attempted-and-failed).
    # M5's own tests use hand-built byte fixtures for Botan in the meantime,
    # documented as a stated limitation in test_scanner.py. Building this for real
    # is the natural way to close that gap later.
    LibraryRecipe(
        name="botan",
        repo_url="https://github.com/randombit/botan.git",
        ref="3.6.1",
        build_cmd=(
            "CXX={cc} python3 configure.py --without-documentation "
            '--cc-abi-flags="{cflags}" && '
            "make -j{jobs} libbotan-3.a"
        ),
        artifact_glob="libbotan-3.a",
        notes=(
            "Botan's configure.py is Python-based, not autotools/CMake; {cc} here is "
            "actually a C++ compiler binary (g++/clang++), not the C compiler used for "
            "the other recipes. Untested this phase -- see the module-level note above."
        ),
    ),
    LibraryRecipe(
        name="libtomcrypt",
        repo_url="https://github.com/libtom/libtomcrypt.git",
        ref="v1.18.2",
        build_cmd='CC={cc} CFLAGS="{cflags}" make -j{jobs} library',
        artifact_glob="libtomcrypt.a",
        notes=(
            "Plain Makefile, no configure step -- the simplest build system in this "
            "table. Untested this phase -- see the module-level note above."
        ),
    ),
)

OPT_LEVELS: tuple[str, ...] = ("-O0", "-O1", "-O2", "-O3")
COMPILERS: tuple[str, ...] = ("gcc", "clang")
