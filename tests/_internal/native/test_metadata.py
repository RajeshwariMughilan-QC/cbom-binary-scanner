from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import CoverageFlag, hypothesis_name
from cbom_binary_scanner._internal.native.metadata import analyze_native_metadata

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "native"
_CORPUS_LIBSODIUM = (
    Path(__file__).parent.parent.parent.parent
    / "corpus"
    / "build"
    / "libsodium"
    / "gcc-O2"
    / "libsodium.a"
)


def test_always_flags_native_presence_and_usage_not_analyzed() -> None:
    result = analyze_native_metadata(b"anything", "a.so", ("a.so",))
    flags = {c.flag for c in result.coverage}
    assert CoverageFlag.NATIVE_PRESENCE in flags
    assert CoverageFlag.NATIVE_USAGE_NOT_ANALYZED in flags


def test_real_elf_with_no_crypto_signal_is_flagged_no_crypto_resolved() -> None:
    data = (FIXTURES / "libexample_elf_x86_64.so").read_bytes()
    result = analyze_native_metadata(data, "libexample.so", ("libexample.so",))
    assert result.evidence == ()
    assert any(c.flag is CoverageFlag.NATIVE_NO_CRYPTO_RESOLVED for c in result.coverage)


def test_unambiguous_rsa_marker_produces_rsa_evidence() -> None:
    """RSA_generate_key_ex is unique to the `rsa` profile's symbols —
    resolved via api_markers.py's profile-derived map, not a hand-typed name."""
    data = b"padding\x00" + b"RSA_generate_key_ex" + b"\x00padding"
    result = analyze_native_metadata(data, "app", ("app",))
    algorithms = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "rsa" in algorithms


def test_curve25519_symbol_produces_curve25519_evidence() -> None:
    data = b"padding\x00" + b"X25519" + b"\x00padding"
    result = analyze_native_metadata(data, "app", ("app",))
    algorithms = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "curve25519" in algorithms


def test_symbol_shared_by_multiple_profiles_produces_no_algorithm_evidence() -> None:
    """EC_KEY_new_by_curve_name is ambiguous among secp256r1/secp384r1/
    secp256k1 — contributes coverage only, never a guessed curve."""
    data = b"padding\x00" + b"EC_KEY_new_by_curve_name" + b"\x00padding"
    result = analyze_native_metadata(data, "app", ("app",))
    assert result.evidence == ()
    assert any(c.flag is CoverageFlag.LINKED_CRYPTO_LIBRARIES for c in result.coverage)


def test_ambiguous_modexp_marker_is_named_honestly_not_guessed() -> None:
    data = b"padding\x00" + b"BN_mod_exp" + b"\x00padding"
    result = analyze_native_metadata(data, "app", ("app",))
    assert len(result.evidence) == 1
    assert "unspecified" in hypothesis_name(result.evidence[0].hypothesis)


def test_ambiguous_modexp_marker_only_emitted_once_even_if_repeated() -> None:
    data = b"BN_mod_exp ... BN_mod_exp_mont_consttime ... EC_POINT_mul"
    result = analyze_native_metadata(data, "app", ("app",))
    assert len(result.evidence) == 1


def test_windows_cng_marker_contributes_coverage_not_a_guessed_algorithm() -> None:
    data = b"padding\x00" + b"BCryptOpenAlgorithmProvider" + b"\x00padding"
    result = analyze_native_metadata(data, "app.exe", ("app.exe",))
    assert result.evidence == ()
    assert any(c.flag is CoverageFlag.LINKED_CRYPTO_LIBRARIES for c in result.coverage)


_VAESENC = b"\xc4\xe2\x71\xdc\xc1"  # from test_hardware.py
_VPCLMULQDQ = b"\xc4\xe3\x71\x44\xc1\x00"


def _names(data: bytes) -> set[str]:
    result = analyze_native_metadata(data, "app", ("app",))
    return {hypothesis_name(e.hypothesis) for e in result.evidence}


def test_hardware_aes_ni_round_sequence_produces_aes_evidence() -> None:
    # AES-128 is ten rounds, so real code is a run of these, never one.
    assert "AES" in _names(_VAESENC * 10)


def test_a_single_coincidental_aes_ni_pattern_is_not_reported() -> None:
    """One 4-byte match is what random data produces once per few MiB —
    measured: 18 of 20 random 4 MiB buffers "contained AES-NI" this way."""
    assert "AES" not in _names(b"\x90" * 64 + _VAESENC + b"\x90" * 64)


def test_pclmulqdq_without_aes_ni_is_crc_folding_not_ghash() -> None:
    # coreutils `cksum` is exactly this: PCLMULQDQ for CRC32, no AES anywhere.
    assert "GHASH" not in _names(_VPCLMULQDQ * 10)
    assert {"AES", "GHASH"} <= _names(_VAESENC * 10 + _VPCLMULQDQ * 10)


def test_instructions_outside_executable_sections_are_ignored() -> None:
    """The same bytes in .rodata (or .rsrc, or appended after the image) are
    data. A real ELF whose .text is clean and whose .rodata holds a run of
    AES-NI encodings must not be reported as using AES-NI."""
    from ._elf_builder import ElfObject, ar_archive

    in_data = ElfObject()
    in_data.text(b"\x90" * 64)
    in_data.rodata(_VAESENC * 10)
    in_code = ElfObject()
    in_code.text(_VAESENC * 10)
    in_code.rodata(b"\x00" * 64)

    assert "AES" not in _names(in_data.build())
    assert "AES" not in _names(in_data.build() + _VAESENC * 10)  # appended overlay
    assert "AES" in _names(in_code.build())
    # A static archive is walked member by member, each with its own sections.
    archive = ar_archive([("clean.o", in_data.build()), ("aes.o", in_code.build())])
    assert "AES" in _names(archive)
    assert "AES" not in _names(ar_archive([("clean.o", in_data.build())]))


def test_real_macho_dylib_produces_linked_crypto_library_coverage() -> None:
    """Gap-closure roadmap Phase 2: a real, genuinely linked Mach-O dylib
    (tests/fixtures/native/libcryptofixture.dylib — see test_macho.py for
    provenance) declares a real `LC_LOAD_DYLIB` dependency on
    `@rpath/libhelpercrypto.dylib`, whose name matches
    `_CRYPTO_LIBRARY_NAME_MARKERS`'s "crypto" substring — this is the
    actual gap Phase 2 closes: before native/macho.py existed, Mach-O
    binaries always got empty `needed_libraries` (elf.py/pe_imports.py both
    silently no-op on non-matching magic), so this coverage could never
    fire for Mach-O at all. `CCCryptorCreate` (Apple CommonCrypto, a real
    symbol name in this fixture's undefined-symbol table) independently
    contributes its own LINKED_CRYPTO_LIBRARIES hit too — that part already
    worked pre-Phase-2, since api_markers.py's raw-byte scan is format-
    agnostic; confirmed here to still work now that macho.py runs first."""
    data = (FIXTURES / "libcryptofixture.dylib").read_bytes()
    result = analyze_native_metadata(data, "libcryptofixture.dylib", ("libcryptofixture.dylib",))
    details = {c.detail for c in result.coverage if c.flag is CoverageFlag.LINKED_CRYPTO_LIBRARIES}
    assert "@rpath/libhelpercrypto.dylib" in details
    assert "CCCryptorCreate" in details
    assert not any(c.flag is CoverageFlag.MACHO_LIB_MISSING for c in result.coverage)


def test_macho_degrades_honestly_when_lief_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same optional-dependency degrade pattern as dex_resolver.py's
    androguard_available() case: a Mach-O file is still magic-byte
    recognized, but MACHO_LIB_MISSING fires honestly instead of silently
    reporting zero linked libraries as if that were a real finding."""
    import importlib.util

    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, *args: object, **kwargs: object) -> object:
        if name == "lief":
            return None
        return real_find_spec(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)

    data = (FIXTURES / "libcryptofixture.dylib").read_bytes()
    result = analyze_native_metadata(data, "libcryptofixture.dylib", ("libcryptofixture.dylib",))
    assert any(c.flag is CoverageFlag.MACHO_LIB_MISSING for c in result.coverage)


def test_missing_lief_does_not_affect_non_macho_files(monkeypatch: pytest.MonkeyPatch) -> None:
    """MACHO_LIB_MISSING must not fire on a file that isn't Mach-O-shaped in
    the first place — a missing optional dependency for a format this file
    isn't is not an honest gap for it."""
    import importlib.util

    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, *args: object, **kwargs: object) -> object:
        if name == "lief":
            return None
        return real_find_spec(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)

    data = (FIXTURES / "libexample_elf_x86_64.so").read_bytes()
    result = analyze_native_metadata(data, "libexample.so", ("libexample.so",))
    assert not any(c.flag is CoverageFlag.MACHO_LIB_MISSING for c in result.coverage)


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_corpus_libsodium_produces_hardware_instruction_evidence() -> None:
    """N2 only (hardware instructions + API markers) — libsodium.a's SHA-256
    hit is a *constant* match (N3, tested in test_constants.py), not a
    hardware-instruction one; confirmed separately via detect_hardware_crypto
    returning sha_extensions=False for this artifact (no SHA-NI instructions
    were emitted for this build)."""
    data = _CORPUS_LIBSODIUM.read_bytes()
    result = analyze_native_metadata(data, "libsodium.a", ("libsodium.a",))
    names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "AES" in names
    assert "GHASH" in names
