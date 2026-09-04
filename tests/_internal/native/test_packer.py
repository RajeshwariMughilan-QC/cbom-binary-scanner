"""tests/fixtures/native/packed_upx_ls is a real system /bin/ls (from the
corpus Docker image) packed with a real `upx --best`, confirmed compressed
138216 -> 59112 bytes. libexample_elf_x86_64.so is the real unpacked ELF
fixture from test_elf.py, reused here as a negative control."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.native.packer import PackerKind, detect_packer

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "native"


def test_real_upx_packed_binary_is_detected() -> None:
    data = (FIXTURES / "packed_upx_ls").read_bytes()
    result = detect_packer(data)
    assert result is not None
    assert result.kind is PackerKind.UPX


def test_real_unpacked_binary_is_not_flagged_as_packed() -> None:
    data = (FIXTURES / "libexample_elf_x86_64.so").read_bytes()
    assert detect_packer(data) is None


def test_upx_section_name_alone_is_also_detected() -> None:
    data = b"padding" + b"UPX0" + b"more padding"
    result = detect_packer(data)
    assert result is not None
    assert result.kind is PackerKind.UPX


def test_ordinary_bytes_are_not_flagged() -> None:
    assert detect_packer(b"nothing packer-related here") is None
