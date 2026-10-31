"""UPX decompression (architecture doc §4). `packer.py` detects; this unpacks.

Runs the system `upx -d` via `subprocess.run` with an argument list, never
`shell=True` (input is untrusted). If `upx` is not on `PATH`, emits
`PACKER_UNPACK_TOOL_MISSING`.

Verified in the corpus Docker image (`upx-ucl`) on the `packed_upx_ls`
fixture. Host tests skip when `upx` is missing.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord


@dataclass(frozen=True)
class UnpackResult:
    unpacked_path: Path | None
    coverage: tuple[CoverageRecord, ...]


def unpack_upx(packed_path: Path, out_dir: Path) -> UnpackResult:
    """Decompress the UPX file at `packed_path` into `out_dir`.

    Returns `unpacked_path=None` with a coverage flag if `upx` is missing or
    fails. Never raises."""
    upx_binary = shutil.which("upx")
    if upx_binary is None:
        return UnpackResult(
            unpacked_path=None,
            coverage=(
                CoverageRecord(
                    CoverageFlag.PACKER_UNPACK_TOOL_MISSING,
                    detail="upx not found on PATH — install it to unpack UPX-compressed binaries",
                ),
            ),
        )

    destination = out_dir / f"{packed_path.name}.upx-unpacked"
    result = subprocess.run(  # noqa: S603 -- fixed binary path from shutil.which, list args, no shell
        [upx_binary, "-d", "-o", str(destination), str(packed_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0 or not destination.exists():
        return UnpackResult(
            unpacked_path=None,
            coverage=(
                CoverageRecord(
                    CoverageFlag.EXTRACT_ERROR,
                    detail=f"upx -d failed: {result.stderr.strip()[:200]}",
                ),
            ),
        )
    return UnpackResult(unpacked_path=destination, coverage=())
