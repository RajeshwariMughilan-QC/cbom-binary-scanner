"""Hand-built byte patterns give deterministic, always-available coverage of
the opcode-matching logic itself. The real-corpus test is additional
confirmation against actual compiled code and is skipped (not failed) when
the Phase 0 corpus hasn't been built locally — see corpus/README.md."""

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


def test_arm_aese_is_detected() -> None:
    data = b"\x00\x43\xb0\x4e"
    assert detect_hardware_crypto(data).arm_crypto_extension is True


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
    """Confirmed via objdump against the real artifact: gcc -maes -mpclmul
    on this AVX-capable build emits VEX-encoded instructions — this is the
    exact case that caught the legacy-only matcher's false negative."""
    hint = detect_hardware_crypto(_CORPUS_LIBSODIUM.read_bytes())
    assert hint.aes_ni is True
    assert hint.pclmulqdq is True
