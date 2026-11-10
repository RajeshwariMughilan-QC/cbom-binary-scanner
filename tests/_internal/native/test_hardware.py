"""Hardware-instruction tests: hand-built patterns, plus a corpus test (skipped without it)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.hardware import detect_hardware_crypto

_CORPUS_LIBSODIUM = (
    Path(__file__).parent.parent.parent.parent
    / "corpus"
    / "build"
    / "libsodium"
    / "gcc-O2"
    / "libsodium.a"
)


def test_no_crypto_instructions_in_plain_bytes() -> None:
    hint = detect_hardware_crypto(b"just some ordinary non-instruction bytes" * 10)
    assert hint.any_detected is False


def test_legacy_aesenc_is_detected() -> None:
    # 66 0F 38 DC /r — AESENC xmm1, xmm2/m128 (modrm byte arbitrary here).
    data = b"\x66\x0f\x38\xdc\xc1"
    assert detect_hardware_crypto(data).aes_ni is True


def test_legacy_pclmulqdq_is_detected() -> None:
    data = b"\x66\x0f\x3a\x44\xc1\x00"
    assert detect_hardware_crypto(data).pclmulqdq is True


def test_vex_encoded_vaeskeygenassist_is_detected() -> None:
    # Real bytes disassembled from the Phase 0 libsodium corpus artifact:
    # c4 e3 79 df e1 01  ->  vaeskeygenassist $0x1,%xmm1,%xmm4
    data = b"\xc4\xe3\x79\xdf\xe1\x01"
    assert detect_hardware_crypto(data).aes_ni is True


def test_vex_encoded_vaesenc_is_detected() -> None:
    # C4 E2 71 DC ... : VEX.128.66.0F38 DC /r — VAESENC, arbitrary vvvv/modrm.
    data = b"\xc4\xe2\x71\xdc\xc1"
    assert detect_hardware_crypto(data).aes_ni is True


def test_vex_encoded_vpclmulqdq_is_detected() -> None:
    data = b"\xc4\xe3\x69\x44\xc1\x00"
    assert detect_hardware_crypto(data).pclmulqdq is True


def test_sha256_extension_is_detected() -> None:
    # 0F 38 CB /r — SHA256RNDS2 (no VEX form exists for this instruction).
    data = b"\x0f\x38\xcb\xc1"
    assert detect_hardware_crypto(data).sha_extensions is True


def _a64(*words: int) -> bytes:
    return b"".join(w.to_bytes(4, "little") for w in words)


# AESE V1.16B, V2.16B / AESMC V1.16B, V1.16B (Arm ARM): registers vary in real code.
_AESE_V1_V2 = 0x4E284800 | (2 << 5) | 1
_AESMC_V1_V1 = 0x4E286800 | (1 << 5) | 1


def test_arm_aes_rounds_are_detected() -> None:
    """One AES-128 block: 10 AESE + 9 AESMC, any registers. (2026-11-10: the constants used
    before were not AES encodings and matched no real code; the old test fed them back.)"""
    rounds = _a64(*[_AESE_V1_V2, _AESMC_V1_V1] * 10)
    assert detect_hardware_crypto(rounds).arm_crypto_extension is True


def test_a_lone_or_misaligned_arm_aes_word_is_chance() -> None:
    lone = bytes(1024) + _a64(_AESE_V1_V2) + bytes(1024)
    assert detect_hardware_crypto(lone).arm_crypto_extension is False
    misaligned = bytes(1) + _a64(*[_AESE_V1_V2, _AESMC_V1_V1] * 10)
    assert detect_hardware_crypto(misaligned).arm_crypto_extension is False


def test_vex_prefix_at_end_of_buffer_does_not_crash() -> None:
    # Regression guard: a lone VEX prefix byte with nothing after it must
    # not index out of bounds.
    assert detect_hardware_crypto(b"\xc4").any_detected is False
    assert detect_hardware_crypto(b"\xc4\xe3\x79").any_detected is False


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_corpus_libsodium_contains_aes_ni_and_pclmulqdq() -> None:
    """libsodium contains VEX-encoded AES-NI and PCLMULQDQ (`gcc -maes -mpclmul` with AVX)."""
    hint = detect_hardware_crypto(_CORPUS_LIBSODIUM.read_bytes())
    assert hint.aes_ni is True
    assert hint.pclmulqdq is True
