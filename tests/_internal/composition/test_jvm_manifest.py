"""Tests for `find_bouncycastle_version` on `bcprov-jdk18on-1.78.1.jar`'s manifest.

The fixture `bcprov_jdk18on_1.78.1_MANIFEST.MF` is extracted from the Maven
Central jar (sha256 `add5915e6acfc6ab5836e1fd8a5e21c6488536a8c1f21f386eeb3bf280b702d7`).
It has `Bundle-Version: 1.78.1` and no `Implementation-Version`."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.composition.jvm_manifest import find_bouncycastle_version

_MANIFEST = (
    Path(__file__).parents[2] / "fixtures" / "managed" / "bcprov_jdk18on_1.78.1_MANIFEST.MF"
).read_bytes()


def test_real_bouncycastle_manifest_resolves_the_real_bundle_version() -> None:
    assert find_bouncycastle_version(_MANIFEST) == "1.78.1"


def test_real_bouncycastle_manifest_has_no_implementation_version_key() -> None:
    # Confirmed directly against the real jar this session — the real
    # signal this profile relies on genuinely isn't Implementation-Version.
    assert b"Implementation-Version" not in _MANIFEST


def test_manifest_with_no_bundle_version_returns_none_not_a_guess() -> None:
    manifest = b"Manifest-Version: 1.0\r\nImplementation-Version: 9.9.9\r\n"
    assert find_bouncycastle_version(manifest) is None


def test_empty_manifest_returns_none() -> None:
    assert find_bouncycastle_version(b"") is None


def test_non_utf8_bytes_return_none_not_a_crash() -> None:
    assert find_bouncycastle_version(b"\xff\xfe\x00Bundle-Version: 1.0\x00") is None


def test_folded_continuation_line_is_unfolded_before_the_key_is_looked_up() -> None:
    # A key whose value is folded across a continuation line, per the real
    # OSGi/JAR manifest spec (a single leading space marks a continuation).
    # Bundle-Version itself isn't folded in the real jar, but Export-Package
    # is (see the module docstring) -- this confirms unfolding doesn't
    # corrupt an unrelated, unfolded header found after it.
    manifest = (
        b'Export-Package: org.bouncycastle;version="1.78.\r\n 1"\r\nBundle-Version: 1.78.1\r\n'
    )
    assert find_bouncycastle_version(manifest) == "1.78.1"


def test_lf_only_manifest_still_parses() -> None:
    manifest = b"Manifest-Version: 1.0\nBundle-SymbolicName: bcpkix\nBundle-Version: 2.0.0\n"
    assert find_bouncycastle_version(manifest) == "2.0.0"


def test_another_bundles_version_is_not_bouncycastles() -> None:
    # Every OSGi bundle has a Bundle-Version; reading it from any manifest reported e.g.
    # jackson-databind 2.17.0 as BouncyCastle 2.17.0.
    manifest = (
        b"Manifest-Version: 1.0\nBundle-SymbolicName: com.fasterxml.jackson.core.jackson-databind\n"
        b"Bundle-Name: Jackson-databind\nBundle-Version: 2.17.0\n"
    )
    assert find_bouncycastle_version(manifest) is None


def test_vendor_header_identifies_bouncycastle() -> None:
    manifest = b"Bundle-Vendor: Legion of the Bouncy Castle Inc.\nBundle-Version: 1.70.0\n"
    assert find_bouncycastle_version(manifest) == "1.70.0"
