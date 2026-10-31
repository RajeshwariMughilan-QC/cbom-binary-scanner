"""Content-addressed deduplication.

Records the first `ContainmentChain` for each SHA-256 and flags later copies
as duplicates. Reusing earlier results for duplicates is the orchestrator's job.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from cbom_binary_scanner._internal.ingest.containment import ContainmentChain

_CHUNK_SIZE = 1 << 20  # 1 MiB


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class DedupResult:
    sha256: str
    is_duplicate: bool
    first_seen: ContainmentChain


@dataclass
class DedupCache:
    """Per-scan duplicate tracker, created by the caller and passed in explicitly."""

    _first_seen: dict[str, ContainmentChain] = field(default_factory=dict)

    def register(self, path: Path, chain: ContainmentChain) -> DedupResult:
        digest = sha256_of(path)
        existing = self._first_seen.get(digest)
        if existing is not None:
            return DedupResult(sha256=digest, is_duplicate=True, first_seen=existing)
        self._first_seen[digest] = chain
        return DedupResult(sha256=digest, is_duplicate=False, first_seen=chain)

    def __len__(self) -> int:
        return len(self._first_seen)
