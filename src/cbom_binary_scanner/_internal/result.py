"""``ScanResult`` — the top-level output of ``cbom_binary_scanner.scan()``.

Kept in its own module rather than added to ``evidence.py`` since it's a
different kind of thing: `EvidenceRecord`/`CoverageRecord` are per-finding
units every producer module speaks in, while `ScanResult` is the one
aggregate a caller actually receives — the boundary between "internal
producer currency" and "public API surface".
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.dynamic.summary import DynamicRunSummary
from cbom_binary_scanner._internal.evidence import CoverageRecord, EvidenceRecord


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

    def to_dict(self) -> dict[str, object]:
        return {
            "artifact_path": self.artifact_path,
            "evidence": [e.to_dict() for e in self.evidence],
            "coverage": [c.to_dict() for c in self.coverage],
            "files_scanned": self.files_scanned,
            "files_skipped": list(self.files_skipped),
            "assets": [a.to_dict() for a in self.assets],
            "dynamic": None if self.dynamic is None else self.dynamic.to_dict(),
        }
