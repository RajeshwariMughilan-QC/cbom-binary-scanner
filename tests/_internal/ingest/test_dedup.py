from __future__ import annotations

import hashlib
from pathlib import Path

from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
from cbom_binary_scanner._internal.ingest.dedup import DedupCache, sha256_of


def test_sha256_of_matches_hashlib_computed_independently(tmp_path: Path) -> None:
    f = tmp_path / "hello.txt"
    f.write_bytes(b"hello world")
    expected = hashlib.sha256(b"hello world").hexdigest()
    assert sha256_of(f) == expected


def test_first_occurrence_is_not_a_duplicate(tmp_path: Path) -> None:
    f = tmp_path / "a.jar"
    f.write_bytes(b"content")
    cache = DedupCache()

    result = cache.register(f, ContainmentChain.root("a.jar"))

    assert result.is_duplicate is False
    assert result.first_seen.render() == "a.jar"


def test_second_occurrence_of_identical_bytes_is_flagged_a_duplicate(tmp_path: Path) -> None:
    f1 = tmp_path / "a.jar"
    f1.write_bytes(b"same content")
    f2 = tmp_path / "b.jar"
    f2.write_bytes(b"same content")
    cache = DedupCache()

    first = cache.register(f1, ContainmentChain.root("a.jar"))
    second = cache.register(f2, ContainmentChain.root("b.jar"))

    assert first.is_duplicate is False
    assert second.is_duplicate is True
    assert second.first_seen.render() == "a.jar"
    assert second.sha256 == first.sha256


def test_different_content_is_never_flagged_a_duplicate(tmp_path: Path) -> None:
    f1 = tmp_path / "a.jar"
    f1.write_bytes(b"content one")
    f2 = tmp_path / "b.jar"
    f2.write_bytes(b"content two")
    cache = DedupCache()

    cache.register(f1, ContainmentChain.root("a.jar"))
    second = cache.register(f2, ContainmentChain.root("b.jar"))

    assert second.is_duplicate is False


def test_cache_length_tracks_unique_content_count(tmp_path: Path) -> None:
    f1 = tmp_path / "a.jar"
    f1.write_bytes(b"x")
    f2 = tmp_path / "b.jar"
    f2.write_bytes(b"x")
    f3 = tmp_path / "c.jar"
    f3.write_bytes(b"y")
    cache = DedupCache()

    cache.register(f1, ContainmentChain.root("a.jar"))
    cache.register(f2, ContainmentChain.root("b.jar"))
    cache.register(f3, ContainmentChain.root("c.jar"))

    assert len(cache) == 2
