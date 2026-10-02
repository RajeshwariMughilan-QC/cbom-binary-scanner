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
    # "deb" (Debian/Ubuntu ar archive) or "apk" (Alpine: concatenated gzip tar
    # streams) — W1b P5 added Alpine for the libraries Debian does not package.
    archive_format: str = "deb"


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
    # --- W1b P5 (2026-10-01): Nettle/hogweed, libgcrypt and Crypto++ from the Debian
    # pool, several versions each; LibreSSL and AWS-LC from Alpine (Debian packages
    # neither). Pinned from the bytes downloaded on that date.
    DebFixture(
        name="Nettle",
        url="https://deb.debian.org/debian/pool/main/n/nettle/libnettle8_3.7.3-1_amd64.deb",
        deb_sha256="e4f8ec31ed14518b241eb7b423ad5ed3f4a4e8ac50aae72c9fd475c569582764",
        so_member="./usr/lib/x86_64-linux-gnu/libnettle.so.8.4",
        expected_version="3.7.3",
    ),
    DebFixture(
        name="Nettle",
        url="https://deb.debian.org/debian/pool/main/n/nettle/libnettle8_3.8.1-2_amd64.deb",
        deb_sha256="45922e6e289ffd92f0f92d2bb9159e84236ff202d552a461bf10e5335b3f0261",
        so_member="./usr/lib/x86_64-linux-gnu/libnettle.so.8.6",
        expected_version="3.8.1",
    ),
    DebFixture(
        name="Nettle",
        url="https://deb.debian.org/debian/pool/main/n/nettle/libnettle8t64_3.10.2-1+b1_amd64.deb",
        deb_sha256="213f9f0119cd63efc2529401547bad5f6d2cea4cae5d05cffdef22f19aabb30e",
        so_member="./usr/lib/x86_64-linux-gnu/libnettle.so.8.11",
        expected_version="3.10.2",
    ),
    DebFixture(
        name="Nettle",
        url="https://deb.debian.org/debian/pool/main/n/nettle/libhogweed6_3.7.3-1_amd64.deb",
        deb_sha256="6aab2e892cdb2dfba45707601bc6c3b19aa228f70ae5841017f14c3b0ca3d22f",
        so_member="./usr/lib/x86_64-linux-gnu/libhogweed.so.6.4",
        expected_version="3.7.3",
    ),
    DebFixture(
        name="Nettle",
        url="https://deb.debian.org/debian/pool/main/n/nettle/libhogweed6_3.8.1-2_amd64.deb",
        deb_sha256="ed8185c28b2cb519744a5a462dcd720d3b332c9b88a1d0002eac06dc8550cb94",
        so_member="./usr/lib/x86_64-linux-gnu/libhogweed.so.6.6",
        expected_version="3.8.1",
    ),
    DebFixture(
        name="Nettle",
        url="https://deb.debian.org/debian/pool/main/n/nettle/libhogweed6t64_3.10.2-1+b1_amd64.deb",
        deb_sha256="d5872392a9d3b9b6e06f3dbd07a3f954346226d9fa2f318c4a3b5732b060fc44",
        so_member="./usr/lib/x86_64-linux-gnu/libhogweed.so.6.11",
        expected_version="3.10.2",
    ),
    DebFixture(
        name="libgcrypt",
        url="https://deb.debian.org/debian/pool/main/libg/libgcrypt20/libgcrypt20_1.8.7-6_amd64.deb",
        deb_sha256="7a2e0eef8e0c37f03f3a5fcf7102a2e3dc70ba987f696ab71949f9abf36f35ef",
        so_member="./usr/lib/x86_64-linux-gnu/libgcrypt.so.20.2.8",
        expected_version="1.8.7",
    ),
    DebFixture(
        name="libgcrypt",
        url="https://deb.debian.org/debian/pool/main/libg/libgcrypt20/libgcrypt20_1.10.1-3+deb12u1_amd64.deb",
        deb_sha256="e7a56552139c693904a6f9712234c05fe918353273a7cbdb5e62f423ad71bb97",
        so_member="./usr/lib/x86_64-linux-gnu/libgcrypt.so.20.4.1",
        expected_version="1.10.1",
    ),
    DebFixture(
        name="libgcrypt",
        url="https://deb.debian.org/debian/pool/main/libg/libgcrypt20/libgcrypt20_1.11.0-7+deb13u1_amd64.deb",
        deb_sha256="f0eb41f8cb40896e0822e9ab65611e8383c12b721c76c54764f744abb4a8c247",
        so_member="./usr/lib/x86_64-linux-gnu/libgcrypt.so.20.5.0",
        expected_version="1.11.0",
    ),
    DebFixture(
        name="libgcrypt",
        url="https://deb.debian.org/debian/pool/main/libg/libgcrypt20/libgcrypt20_1.12.4-2_amd64.deb",
        deb_sha256="e2736abceb853d036da0eb0e9f93992dcd31636fe667ef3372d203f53fe30d9c",
        so_member="./usr/lib/x86_64-linux-gnu/libgcrypt.so.20.8.9",
        expected_version="1.12.4",
    ),
    DebFixture(
        name="Crypto++",
        url="https://deb.debian.org/debian/pool/main/libc/libcrypto++/libcrypto++8_8.4.0-1_amd64.deb",
        deb_sha256="0d47ee9a173104c681798a26225e38296abfd622e80cd3d9f4ab7bd0fb00b208",
        so_member="./usr/lib/x86_64-linux-gnu/libcrypto++.so.8.4.0",
        expected_version="8.4.0",
    ),
    DebFixture(
        name="Crypto++",
        url="https://deb.debian.org/debian/pool/main/libc/libcrypto++/libcrypto++8_8.7.0+git220824-1_amd64.deb",
        deb_sha256="4ebed2e8d045b947e88dacfcad62fa66e3c7a3c35aaf0ab3ccc16306f06c116e",
        so_member="./usr/lib/x86_64-linux-gnu/libcrypto++.so.8.7.0",
        expected_version="8.7.0",
    ),
    DebFixture(
        name="Crypto++",
        url="https://deb.debian.org/debian/pool/main/libc/libcrypto++/libcrypto++8t64_8.9.0-3_amd64.deb",
        deb_sha256="3762ffa9b002796e95b7acde89d21142deb71e0d0a06b8e682ac323687eff2ce",
        so_member="./usr/lib/x86_64-linux-gnu/libcrypto++.so.8.9.0",
        expected_version="8.9.0",
    ),
    DebFixture(
        name="LibreSSL",
        url="https://dl-cdn.alpinelinux.org/alpine/edge/community/x86_64/libressl4.3-libcrypto-4.3.2-r0.apk",
        deb_sha256="06ae113538bb05878f2b9a55d3032b457bde0f68a6a92f86e0d10e47e98ca16a",
        so_member="usr/lib/libcrypto.so.57.0.2",
        expected_version="4.3.2",
        archive_format="apk",
    ),
    DebFixture(
        name="AWS-LC",
        url="https://dl-cdn.alpinelinux.org/alpine/edge/community/x86_64/aws-lc-5.10.0-r0.apk",
        deb_sha256="55b09d84b02a0001377db8857bbb967e74c3d5982b08269a487e51cf15b1b3f4",
        so_member="usr/lib/libcrypto.so",
        expected_version="5.10.0",
        archive_format="apk",
    ),
)
