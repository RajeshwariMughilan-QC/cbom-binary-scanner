"""Content-addressed deduplication.

A file that recurs across a large artifact — the same jar vendored into
five container layers, say — is hashed once and identified as a repeat
everywhere else it appears. This module only does identification: it
records which :class:`ContainmentChain` first produced a given SHA-256 and
flags every later occurrence as a duplicate of it. *Reusing* a prior
producer-module result for a duplicate is an orchestration concern for
whichever module runs the analyzers (not yet built) — scoping it there
avoids this module guessing at a caching contract before anything exists to
cache.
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
    """Not global state — constructed once per scan by the caller and
    threaded through explicitly, same as :class:`ExtractLimits`."""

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
