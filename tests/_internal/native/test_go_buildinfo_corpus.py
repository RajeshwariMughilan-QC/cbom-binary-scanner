"""Real-binary tests for Go `buildinfo` (dossier 0003).

Same fixtures as `test_go_pclntab_corpus.py` — the Go distribution's own
binaries from `corpus/scripts/fetch_go_fixtures.py`, checksum-verified, plus
whatever the encoding boundary at Go 1.18 does to them. Skips on a clean
checkout.

The synthetic tests prove the parser agrees with the format as documented.
These prove it agrees with what seven real toolchains actually emit — which is
where the encoding split (pointer before 1.18, inline after) shows up, and
that split is invisible to a fixture we wrote ourselves.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.go_buildinfo import (
    GoBuildInfoEncoding,
    read_build_info,
)

_GO_CORPUS = Path(__file__).parent.parent.parent.parent / "corpus" / "build" / "go"
_MANIFEST = _GO_CORPUS / "manifest.json"
_MISSING = "corpus/build/go absent — run corpus/scripts/fetch_go_fixtures.py"


def _entries() -> list[dict[str, object]]:
    if not _MANIFEST.is_file():
        return []
    data: list[dict[str, object]] = json.loads(_MANIFEST.read_text(encoding="utf-8"))["binaries"]
    return data


_ENTRIES = _entries()
_IDS = [str(e["path"]) for e in _ENTRIES]

# Measured: the encoding changed at Go 1.18, independently of the pclntab
# format change at the same release.
_POINTER_RELEASES = ("go1.15.15", "go1.16", "go1.17.13")


def _is_pointer(entry: dict[str, object]) -> bool:
    return str(entry["go_version"]) in _POINTER_RELEASES


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize("entry", _ENTRIES, ids=_IDS)
def test_every_binary_reports_the_encoding_its_release_uses(entry: dict[str, object]) -> None:
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    info = read_build_info(data)

    assert info is not None, "every Go binary embeds buildinfo"
    if _is_pointer(entry):
        assert info.encoding is GoBuildInfoEncoding.POINTER
        assert info.toolchain is None
        assert info.dependencies_recorded is False
    else:
        assert info.encoding is GoBuildInfoEncoding.INLINE
        assert info.dependencies_recorded is True


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize(
    "entry", [e for e in _ENTRIES if not _is_pointer(e)], ids=lambda e: str(e["path"])
)
def test_the_toolchain_version_matches_the_release_that_built_it(
    entry: dict[str, object],
) -> None:
    """The strongest available end-to-end check: these binaries ship *inside*
    the release tarball, so the version they report must be the version we
    downloaded. A misparsed varint or a wrong header size would not survive
    this."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()

    info = read_build_info(data)

    assert info is not None
    assert info.toolchain == str(entry["go_version"])


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
@pytest.mark.parametrize("entry", _ENTRIES, ids=_IDS)
def test_godebug_findings_are_all_from_the_known_table(entry: dict[str, object]) -> None:
    """Real `DefaultGODEBUG` strings carry a dozen unrelated settings
    (`asynctimerchan`, `httpmuxgo121`, `winsymlink`). None of them may leak
    into findings, and every finding must carry its citation."""
    data = (_GO_CORPUS / str(entry["path"])).read_bytes()
    info = read_build_info(data)
    assert info is not None

    for finding in info.godebug:
        assert finding.changed_in.startswith("go1.")
        assert finding.meaning
        assert finding.value != ""


@pytest.mark.skipif(not _ENTRIES, reason=_MISSING)
def test_a_modern_toolchain_binary_reports_its_pinned_weak_defaults() -> None:
    """The Go 1.23 toolchain is itself built with an older `go` directive, so
    it ships with 3DES and RSA key exchange restored — a real, reproducible
    instance of the finding this module exists to make, in a binary anyone can
    download and check."""
    matching = [e for e in _ENTRIES if e["go_version"] == "go1.23.4" and e["binary"] == "go"]
    if not matching:
        pytest.skip("go1.23.4 fixture absent")
    data = (_GO_CORPUS / str(matching[0]["path"])).read_bytes()

    info = read_build_info(data)

    assert info is not None
    settings = {f.setting: f.value for f in info.godebug}
    assert settings.get("tls3des") == "1"
    assert settings.get("tlsrsakex") == "1"
    assert settings.get("tls10server") == "1"
