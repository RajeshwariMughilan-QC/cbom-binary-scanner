"""RubyGems package metadata (scripts/gem_metadata.py, dossier 0034)."""

from __future__ import annotations

import gzip

from cbom_binary_scanner._internal.scripts.gem_metadata import is_gem_member, library_from_metadata


def test_known_members_only_directly_inside_a_gem() -> None:
    assert is_gem_member(("x-1.0.gem", "metadata.gz"))
    assert is_gem_member(("app.tar", "vendor/cache/x-1.0.gem", "checksums.yaml.gz"))
    assert not is_gem_member(("x-1.0.gem", "data.tar.gz"))
    assert not is_gem_member(("x.tar", "metadata.gz"))
    assert not is_gem_member(("metadata.gz",))


def test_name_and_version_from_the_specification() -> None:
    spec = b"""--- !ruby/object:Gem::Specification
name: nokogiri
version: !ruby/object:Gem::Version
  version: '1.16.7'
platform: x86_64-linux
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '3.0'
"""
    fp = library_from_metadata(gzip.compress(spec))
    assert fp is not None
    assert (fp.name, fp.ecosystem, fp.version) == ("nokogiri", "gem", "1.16.7")


def test_unreadable_or_nameless_metadata_names_nothing() -> None:
    assert library_from_metadata(b"not gzip") is None
    assert library_from_metadata(gzip.compress(b"--- {}\n")) is None
