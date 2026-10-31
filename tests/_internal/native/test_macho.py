"""Mach-O parser tests on real cross-compiled dylibs.

No macOS SDK here, so the fixtures were built in `ubuntu:24.04` with
`clang` + `ld64.lld` for `x86_64-apple-macosx11.0`:
- `libhelpercrypto.dylib`: `helper_noop`, built with `-nostdlib
  -fno-stack-protector -dynamiclib -install_name @rpath/libhelpercrypto.dylib`.
- `libcryptofixture.dylib`: declares `CCCryptorCreate` and
  `SecRandomCopyBytes`, calls `helper_noop()`; linked with
  `-L. -lhelpercrypto -Wl,-undefined,dynamic_lookup`.

Limitation: nothing links `libSystem`, so system-framework dependencies are
not shown; imported symbols are still correct.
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
    # lief is a required dependency, installed in every environment —
    # confirms the check works against the real
    # installation, not a mock.
    assert lief_available() is True


def test_real_dylib_needed_libraries_excludes_self_id_dylib() -> None:
    """`needed_libraries` lists `@rpath/libhelpercrypto.dylib`, not the dylib's own id."""
    info = parse_macho(FIXTURE.read_bytes())
    assert info.needed_libraries == ("@rpath/libhelpercrypto.dylib",)


def test_real_dylib_imported_symbols_include_apple_crypto_api_names() -> None:
    """Imports include `_CCCryptorCreate` and `_SecRandomCopyBytes` (Mach-O leading underscore)."""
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
