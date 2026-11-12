"""`ScanResult`: the top-level output of `cbom_binary_scanner.scan()`.

Separate from `evidence.py`: records are internal units; this is the public aggregate.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.dynamic.summary import DynamicRunSummary
from cbom_binary_scanner._internal.evidence import CoverageRecord, EvidenceRecord
from cbom_binary_scanner._internal.params.report import ParameterReport


@dataclass(frozen=True)
class ScanResult:
    artifact_path: str
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]
    files_scanned: int
    files_skipped: tuple[str, ...]
    assets: tuple[CryptographicAsset, ...] = ()  # M7's correlated view over `evidence` —
    # additive, never a replacement: every raw record stays in `evidence` for full audit.
    dynamic: DynamicRunSummary | None = None  # M6's account of its own run. `None` means
    # dynamic analysis was not requested at all — distinct from a `DynamicRunSummary`
    # with `attempted=False`, which means it was requested and could not run (and the
    # `coverage` records say why). Defaulted, so a static-only scan is unchanged.
    parameters: tuple[ParameterReport, ...] = ()  # the optional Ghidra pass (`--ghidra`): one
    # report per Go binary it ran on, including runs that failed. Empty when not requested.
    libraries: tuple[LibraryFingerprint, ...] = ()  # every library identified (jar metadata,
    # Go build info, version strings), once each -- the CBOM's `library` components.

    def to_dict(self) -> dict[str, object]:
        return {
            "artifact_path": self.artifact_path,
            "evidence": [e.to_dict() for e in self.evidence],
            "coverage": [c.to_dict() for c in self.coverage],
            "files_scanned": self.files_scanned,
            "files_skipped": list(self.files_skipped),
            "assets": [a.to_dict() for a in self.assets],
            "dynamic": None if self.dynamic is None else self.dynamic.to_dict(),
            "parameters": [p.to_dict() for p in self.parameters],
            "libraries": [library_dict(fp) for fp in self.libraries],
        }


def library_dict(fp: LibraryFingerprint) -> dict[str, object]:
    return {
        "name": fp.name,
        "ecosystem": fp.ecosystem,
        "version": fp.version,
        "confidence": fp.confidence.value,
        "source": fp.source,
    }
