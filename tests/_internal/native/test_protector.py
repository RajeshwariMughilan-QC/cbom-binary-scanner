"""Hand-built synthetic markers only — no real Themida/VMProtect sample is
available in this environment (both are paid commercial tools). See
protector.py's module docstring and docs/native-tiers.md for the caveat
this implies about detection accuracy against real protected binaries."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.native.packer import detect_packer
from cbom_binary_scanner._internal.native.protector import ProtectorKind, detect_protector


def test_vmprotect_section_name_is_detected() -> None:
    data = b"padding" + b".vmp0" + b"padding"
    result = detect_protector(data)
    assert result is not None
    assert result.kind is ProtectorKind.VMPROTECT


def test_themida_section_name_is_detected() -> None:
    data = b"padding" + b".themida" + b"padding"
    result = detect_protector(data)
    assert result is not None
    assert result.kind is ProtectorKind.THEMIDA


def test_themida_string_marker_is_detected() -> None:
    data = b"padding" + b"WinLicense" + b"padding"
    result = detect_protector(data)
    assert result is not None
    assert result.kind is ProtectorKind.THEMIDA


def test_ordinary_bytes_are_not_flagged() -> None:
    assert detect_protector(b"nothing protector-related here at all") is None


def test_real_upx_packed_binary_is_not_misdetected_as_a_protector() -> None:
    """Cross-check against Phase 3's real UPX fixture: compression and
    VM-protection are different things and must not be conflated."""
    fixture = Path(__file__).parent.parent.parent / "fixtures" / "native" / "packed_upx_ls"
    data = fixture.read_bytes()
    assert detect_protector(data) is None
    assert detect_packer(data) is not None  # sanity: it IS packed, just not protected
