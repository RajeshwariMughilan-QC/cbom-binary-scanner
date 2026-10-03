"""Phase 0 gate: vendored snapshots are intact and the package never fetches.

Two properties, both offline:

1. Every file listed in every `vendor/**/MANIFEST.toml` still hashes to the
   SHA-256 the manifest records. A snapshot is a *claim* about upstream bytes
   at a date; without this the claim rots silently — someone edits a vendored
   file to "fix" something and the provenance is a lie from then on.
2. No manifest is missing a licence or a source URL. The plan's licence
   exclusions (GPLv2 rule sets) are enforced by review, and review needs the
   licence written where it is visible.

`scripts/vendor_fetch.py` is deliberately *not* imported here: it is the only
code in the repository that opens a socket, and the test suite must run with
the network unplugged.
"""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path

import pytest

VENDOR_ROOT = Path(__file__).resolve().parent.parent / "vendor"

# Licences permitted to enter the tree, per
# docs/plans/x1-knowledge-base-expansion.md §"Licensing constraint". The
# project ships under a proprietary licence, so a GPL/DRL-licensed rule set
# would contaminate it — the exclusion is enforced at review, and this list
# is what a reviewer checks against.
# APSL-2.0 is here for the `apple-commoncrypto` snapshot, and it is the one
# entry that is not a plain permissive licence: it carries a *file-level*
# copyleft, obliging publication of modifications to the APSL-covered files
# themselves. The snapshot is vendored verbatim and never edited (the hash
# check above is what enforces that), and nothing APSL-covered is compiled
# into the product — the headers are read at generation time to verify that
# symbol names exist and to extract the library's own algorithm
# enumerations. Without them the macOS hooks cannot name an algorithm at
# all, because CommonCrypto passes it as a bare integer. A reviewer should
# confirm that reading still holds before a second APSL source is added,
# rather than treating this entry as APSL being generally fine here.
# "IETF Trust" covers RFC / Internet-Draft text vendored unmodified (the Trust
# Legal Provisions permit reproducing it in unmodified form); it is read at
# generation time to parse constant tables and nothing from it is compiled in.
# "MPL-2.0" is the second file-level-copyleft entry (after APSL-2.0): Mozilla's
# server-side TLS guidelines JSON is vendored unmodified with its LICENSE and read at
# generation time for the minimum DH size; nothing MPL-covered is edited or compiled in.
# "ISC" (dossier 0011) is MIT-equivalent: libsodium's and LibreSSL's export lists. LibreSSL's
# inherited code is under the BSD-style OpenSSL + SSLeay licences (notice-preserving, no
# copyleft); only exported symbol names are read, at generation time.
# "BSD" is for OpenSSH's own format documents and sshkey.c (`openssh-key-format`), whose
# LICENCE states every component is "under a BSD licence, or a licence more free than that";
# read by tests only, to check the key-file parser's format literals, never compiled in.
_PERMITTED_LICENCE_MARKERS = (
    "Apache-2.0",
    "MIT",
    "public domain",
    "CC0",
    "APSL-2.0",
    "IETF Trust",
    "MPL-2.0",
    "ISC",
    "BSD",
)


def _manifests() -> list[Path]:
    return sorted(VENDOR_ROOT.rglob("MANIFEST.toml"))


def test_at_least_one_snapshot_is_vendored() -> None:
    """Guards the failure mode where `vendor/` is emptied or excluded from a
    checkout and every test below then passes vacuously."""
    assert _manifests(), f"no vendored snapshots found under {VENDOR_ROOT}"


@pytest.mark.parametrize("manifest_path", _manifests(), ids=lambda p: str(p.parent.name))
def test_vendored_bytes_match_their_manifest(manifest_path: Path) -> None:
    manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    snapshot = manifest_path.parent

    assert manifest["file"], f"{manifest_path} lists no files"
    for entry in manifest["file"]:
        target = snapshot / entry["path"]
        assert target.is_file(), f"{target} is listed in the manifest but missing"
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        assert digest == entry["sha256"], (
            f"{target} no longer matches its manifest hash — a vendored snapshot "
            "is a record of upstream bytes at a date and must not be edited in place; "
            "re-fetch with scripts/vendor_fetch.py instead"
        )


@pytest.mark.parametrize("manifest_path", _manifests(), ids=lambda p: str(p.parent.name))
def test_every_snapshot_records_provenance_and_a_permitted_licence(manifest_path: Path) -> None:
    manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest.get("source"), f"{manifest_path} names no source"
    assert manifest.get("fetched"), f"{manifest_path} records no fetch date"
    licence = manifest.get("license", "")
    assert any(marker in licence for marker in _PERMITTED_LICENCE_MARKERS), (
        f"{manifest_path} declares licence {licence!r}, which is not on the permitted "
        "list — see docs/plans/x1-knowledge-base-expansion.md §Licensing constraint"
    )
    for entry in manifest["file"]:
        assert entry["url"].startswith("https://"), f"{entry['path']} has no https source URL"
