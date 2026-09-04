"""Mach-O parser tests.

`tests/fixtures/native/libcryptofixture.dylib` and `libhelpercrypto.dylib`
are real, genuinely compiled-and-linked Mach-O x86_64 dylibs — not hand-built
bytes. This dev machine has neither a macOS SDK nor a native Mach-O
toolchain (see docs/decisions/0003-engineering-standards.md's identical
reasoning for why corpus/Dockerfile cross-compiles ELF fixtures via Docker),
so they were cross-compiled inside an `ubuntu:24.04` container using
`clang`+`lld` (LLVM's Mach-O-capable linker, `ld64.lld`) targeting
`x86_64-apple-macosx11.0`:

- `libhelpercrypto.dylib`: a trivial real function (`helper_noop`), linked
  standalone with `-nostdlib -fno-stack-protector -dynamiclib
  -install_name @rpath/libhelpercrypto.dylib` (no macOS SDK/libSystem
  needed for a self-contained dylib with no libc calls).
- `libcryptofixture.dylib`: declares (but never defines) `CCCryptorCreate`
  and `SecRandomCopyBytes` — real Apple CommonCrypto/Security.framework
  symbol names, matching `api_markers.py`'s existing `APPLE_COMMON_CRYPTO`
  marker table — and calls `helper_noop()`. Linked against the real
  `libhelpercrypto.dylib` above (`-L. -lhelpercrypto`, producing a genuine
  `LC_LOAD_DYLIB` entry for `@rpath/libhelpercrypto.dylib`) with
  `-Wl,-undefined,dynamic_lookup` for the CommonCrypto/Security symbols
  (no macOS SDK stub library available to link against for those).

**Honest limitation of this fixture**: because no macOS SDK is available,
nothing here links against `libSystem` (Apple's libc), so this fixture
cannot demonstrate `needed_libraries` picking up a system-framework name
like `/usr/lib/system/libcommonCrypto.dylib` — only the real, genuinely
linked `@rpath/libhelpercrypto.dylib` dependency. `imported_symbols`
correctly reflects the real CommonCrypto/Security symbol names either way,
since those come from the symbol table regardless of how (or whether) the
providing library was linked.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.native.macho import (
    lief_available,
    looks_like_macho,
    parse_macho,
)

FIXTURE = Path(__file__).parent.parent.parent / "fixtures" / "native" / "libcryptofixture.dylib"


def test_lief_available_reflects_real_installation() -> None:
    # lief is a real, installed dependency in this dev/test environment
    # (the 'macho' extra) — confirms the check works against the real
    # installation, not a mock.
    assert lief_available() is True


def test_real_dylib_needed_libraries_excludes_self_id_dylib() -> None:
    """Confirms the real, genuinely linked `@rpath/libhelpercrypto.dylib`
    dependency is reported, and that the dylib's own self-identifying
    LC_ID_DYLIB entry (which `binary.libraries` also yields) is excluded —
    `needed_libraries` means "external dependency", matching
    `ElfInfo.needed_libraries`'s DT_NEEDED semantics."""
    info = parse_macho(FIXTURE.read_bytes())
    assert info.needed_libraries == ("@rpath/libhelpercrypto.dylib",)


def test_real_dylib_imported_symbols_include_apple_crypto_api_names() -> None:
    """`CCCryptorCreate`/`SecRandomCopyBytes` are real, undefined (never
    defined in this fixture) symbols the C compiler emits with a leading
    underscore per the Mach-O/Apple C ABI — confirms real symbol-table
    extraction, not a byte-pattern guess."""
    info = parse_macho(FIXTURE.read_bytes())
    assert "_CCCryptorCreate" in info.imported_symbols
    assert "_SecRandomCopyBytes" in info.imported_symbols
    assert "_helper_noop" in info.imported_symbols  # the real cross-dylib call


def test_non_macho_bytes_yield_empty_result() -> None:
    info = parse_macho(b"not a Mach-O file at all")
    assert info.needed_libraries == ()
    assert info.imported_symbols == ()


def test_empty_bytes_yield_empty_result_not_an_exception() -> None:
    info = parse_macho(b"")
    assert info.needed_libraries == ()
    assert info.imported_symbols == ()


def test_truncated_fat_magic_yields_empty_result_not_an_exception() -> None:
    # CAFEBABE with no room for the arch-count field.
    info = parse_macho(b"\xca\xfe\xba\xbe")
    assert info.needed_libraries == ()
    assert info.imported_symbols == ()


def test_looks_like_macho_recognizes_all_four_thin_magics() -> None:
    for magic in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    ):
        assert looks_like_macho(magic + b"\x00" * 16) is True


def test_looks_like_macho_rejects_elf_and_pe_magics() -> None:
    assert looks_like_macho(b"\x7fELF" + b"\x00" * 16) is False
    assert looks_like_macho(b"MZ" + b"\x00" * 16) is False


def test_looks_like_macho_cafebabe_requires_plausible_fat_arch_count() -> None:
    # CAFEBABE is also a JVM classfile magic — router.py's own disambiguator
    # (plausible fat-arch count, 1-30) is mirrored here for the same reason.
    implausible = b"\xca\xfe\xba\xbe" + (1000).to_bytes(4, "big") + b"\x00" * 8
    assert looks_like_macho(implausible) is False

    plausible = b"\xca\xfe\xba\xbe" + (2).to_bytes(4, "big") + b"\x00" * 8
    assert looks_like_macho(plausible) is True
