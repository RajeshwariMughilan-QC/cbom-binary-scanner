"""Packer decompression (architecture doc §4/M0 Step 2): "detect it and
decompress before analysis, otherwise the analysis would be looking at
compressed garbage." `packer.py` (Phase 3) only detects; this module does
the decompression `packer.py`'s own docstring flagged as not yet built.

**UPX only**, matching `packer.py`'s detection scope. Shells out to a system
`upx -d` binary — `subprocess.run` with a list of args, never `shell=True`
(this project's own security standard, and unlike the corpus build
scripts, this code parses/handles genuinely untrusted input, so the
`shell=True` exception documented there does not apply here). If `upx`
isn't found on `PATH`, degrades to `CoverageFlag.PACKER_UNPACK_TOOL_MISSING`
— the same optional-dependency pattern QDrishti uses for `pycdlib`/
`rpmfile` (`docs/ingestion.md`), never a crash or a silent skip.

**Verification note:** this dev machine has no working `upx` on `PATH`
(a Chocolatey install attempt failed on a lock-file permissions issue
unrelated to this project). The real unpack path — round-tripping the real
`packed_upx_ls` fixture from Phase 3 through an actual `upx -d` and
confirming valid ELF bytes come out — was verified inside the corpus
Docker image, where `upx-ucl` is already installed (Phase 3's packer.py
tests were built using it). The automated test suite here uses
`pytest.mark.skipif(shutil.which("upx") is None, ...)` for the equivalent
host-side test, consistent with how ISO/RPM optional-dependency tests
behave when their library isn't installed.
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
    """Decompresses a UPX-packed file at ``packed_path`` into a new file
    under ``out_dir``. Returns ``unpacked_path=None`` with a coverage flag
    if the ``upx`` tool isn't available or the decompression itself fails
    (a corrupted or unsupported-format packed file) — never raises."""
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
