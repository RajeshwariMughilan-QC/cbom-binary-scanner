"""Pinned real-package fixtures for the four crypto libraries `corpus/recipes.py`
doesn't build from source this phase (Botan, LibTomCrypt, GnuTLS, NSS — see
`docs/decisions/0007-composition-fingerprinting-scope.md`).

These are official, pre-built Debian/Ubuntu binary packages, not built by this
project's own Docker pipeline — a *different*, still-real provenance shape:
`recipes.py`'s artifacts are "we compiled this from pinned source"; these are
"a Linux distribution's own build, pinned by exact package filename and the
`.deb` file's own SHA-256". Both are real, ground-truth compiled machine code;
neither is a hand-built byte string. Used because Botan/LibTomCrypt/GnuTLS/NSS
either weren't attempted via Docker this phase (time budget) or have a heavier
dependency chain (GnuTLS needs nettle/gmp, NSS needs NSPR + its own
`build.sh`) that makes a from-source Docker build a larger undertaking than
downloading an official, reproducibly-pinned binary.

``deb_sha256`` pins the exact `.deb` file (not just a version number) so a
re-fetch can be verified byte-for-byte against what was inspected when this
recipe was written — the same reproducibility guarantee `LibraryRecipe.ref`
gives a git-cloned source build, applied to a downloaded artifact instead.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DebFixture:
    name: str  # matches LibraryProfile.name in library_profiles.py
    url: str
    deb_sha256: str  # sha256 of the .deb file itself, pinned for reproducibility
    so_member: str  # path of the real .so inside data.tar, as tarfile.getnames() reports it
    # the real version compiled into this exact .so, confirmed by direct inspection
    expected_version: str


DEB_FIXTURES: tuple[DebFixture, ...] = (
    DebFixture(
        name="Botan",
        url="https://deb.debian.org/debian/pool/main/b/botan/libbotan-2-19_2.19.5+dfsg-4_amd64.deb",
        deb_sha256="ea6e3e42c2220f3df9fd5235872d0548f6243dedc0078fc3d4c85eb1d29ed791",
        so_member="./usr/lib/x86_64-linux-gnu/libbotan-2.so.19.19.5",
        expected_version="2.19.5",
    ),
    DebFixture(
        name="LibTomCrypt",
        url=(
            "http://archive.ubuntu.com/ubuntu/pool/universe/libt/libtomcrypt/"
            "libtomcrypt1_1.18.2+dfsg-7build2_amd64.deb"
        ),
        deb_sha256="108fc3bf6c54398c610907be317272a0b54cfaf9c49588fa9bc91aa8f24f326f",
        so_member="./usr/lib/x86_64-linux-gnu/libtomcrypt.so.1.0.1",
        expected_version="1.18.2",
    ),
    DebFixture(
        name="GnuTLS",
        url="https://deb.debian.org/debian/pool/main/g/gnutls28/libgnutls30t64_3.8.13-1_amd64.deb",
        deb_sha256="81f7f28a3968228293cabf6a92f7d6b2a8807f64ccf57469f2ce9a06b7b226af",
        so_member="./usr/lib/x86_64-linux-gnu/libgnutls.so.30.42.0",
        expected_version="3.8.13",
    ),
    DebFixture(
        name="NSS",
        url="https://deb.debian.org/debian/pool/main/n/nss/libnss3_3.127-1_amd64.deb",
        deb_sha256="bd88adc9b88f8dde0e6de5ca84d6868425e1e20cbc56103c09da87dc1ac13eeb",
        so_member="./usr/lib/x86_64-linux-gnu/libnss3.so",
        expected_version="3.127",
    ),
)
