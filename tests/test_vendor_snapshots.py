"""Vendored snapshot tests (Phase 0), offline.

1. Every file in every `vendor/**/MANIFEST.toml` still has its recorded SHA-256.
2. Every manifest has a licence and a source URL.

`scripts/vendor_fetch.py` is not imported: it is the only code that uses
the network, and tests must run offline.
"""

from __future__ import annotations

import hashlib
import re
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
    # The company's own earlier work (the QuantShield source-scanner knowledge base, dossier
    # 0020): its own material, vendored only where its rows describe a permitted library's API.
    "QClairVoyance internal",
    # CrySL's rule sets (dossier 0023): file-level copyleft like MPL-2.0 above, on the same
    # terms -- vendored unmodified with their LICENSE, read only by the generator for API names,
    # argument positions and value sets; nothing EPL-covered is edited, compiled in or shipped.
    "EPL-2.0",
    # CPython's opcode tables and magic-number history (dossier 0024): the PSF License, a
    # permissive BSD-style licence; read by the generator only (ast / regular expressions).
    "PSF-2.0",
    # PHP (dossier 0034; allowed by the user 2026-11-12): php-src's function stubs and sodium
    # glue under the PHP License 3.01, a permissive BSD-style licence (keep the notice; a
    # product may not be called "PHP"), and the PHP manual under CC BY 3.0 (attribution) --
    # vendored unmodified with their licences, read only by the generator.
    "PHP License 3.01",
    "CC BY 3.0",
)

# A private source is read from a clone at one commit: `git:<repo>@<40-hex commit>:<path>`.
_PINNED_GIT = re.compile(r"^git:.+@[0-9a-f]{40}:.+$")


def _manifests() -> list[Path]:
    return sorted(VENDOR_ROOT.rglob("MANIFEST.toml"))


def test_at_least_one_snapshot_is_vendored() -> None:
    """At least one snapshot exists, so the tests below are not vacuous."""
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
        assert entry["url"].startswith("https://") or _PINNED_GIT.match(entry["url"]), (
            f"{entry['path']} has neither an https source URL nor a pinned git commit"
        )
