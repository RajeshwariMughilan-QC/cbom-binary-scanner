"""UPX round-trip on the `packed_upx_ls` fixture; skipped without `upx` on PATH.

Verified in the corpus image (`upx-ucl`): 59,112 -> 138,216 bytes, valid ELF.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import CoverageFlag
from cbom_binary_scanner._internal.native.binary_image import read_image
from cbom_binary_scanner._internal.native.unpack import unpack_upx

FIXTURE = Path(__file__).parent.parent.parent / "fixtures" / "native" / "packed_upx_ls"


def test_missing_upx_tool_degrades_to_a_coverage_flag_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    result = unpack_upx(FIXTURE, tmp_path)
    assert result.unpacked_path is None
    assert any(c.flag is CoverageFlag.PACKER_UNPACK_TOOL_MISSING for c in result.coverage)


def test_unpacking_a_non_packed_file_fails_honestly_not_silently(tmp_path: Path) -> None:
    if shutil.which("upx") is None:
        pytest.skip("upx not on PATH — see unpack.py module docstring")
    not_packed = tmp_path / "not_packed.bin"
    not_packed.write_bytes(b"not a upx-compressed file at all")
    result = unpack_upx(not_packed, tmp_path)
    assert result.unpacked_path is None
    assert any(c.flag is CoverageFlag.EXTRACT_ERROR for c in result.coverage)


@pytest.mark.skipif(
    shutil.which("upx") is None,
    reason="upx not on PATH — see unpack.py module docstring for the Docker-verified alternative",
)
def test_real_upx_unpack_restores_a_valid_elf(tmp_path: Path) -> None:
    result = unpack_upx(FIXTURE, tmp_path)

    assert result.unpacked_path is not None
    assert result.coverage == ()

    unpacked_bytes = result.unpacked_path.read_bytes()
    assert unpacked_bytes[:4] == b"\x7fELF"
    assert len(unpacked_bytes) > FIXTURE.stat().st_size  # decompressed is larger than packed

    image = read_image(unpacked_bytes)
    assert image is not None
    assert "libc.so.6" in image.needed_libraries
