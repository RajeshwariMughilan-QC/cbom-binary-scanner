"""End-to-end pipeline tests against real files where they exist (the
Phase 3 ELF fixture, the real UPX-packed fixture, real corpus libraries)
and hand-built ones only where nothing real is available (protected
binaries — see protector.py's own caveat)."""

from __future__ import annotations

import json
import logging
import shutil
import tempfile
import zipfile
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.evidence import (
    CONFIDENCE_ORDER,
    Confidence,
    CoverageFlag,
    hypothesis_name,
)

_LOGGER = logging.getLogger("cbom_binary_scanner.tests")
FIXTURES = Path(__file__).parent.parent / "fixtures" / "native"
_CORPUS_LIBSODIUM = (
    Path(__file__).parent.parent.parent
    / "corpus"
    / "build"
    / "libsodium"
    / "gcc-O2"
    / "libsodium.a"
)
_CORPUS_WOLFSSL = (
    Path(__file__).parent.parent.parent / "corpus" / "build" / "wolfssl" / "gcc-O0" / "libwolfssl.a"
)


def _scan(path: Path) -> cbom_binary_scanner.ScanResult:
    return cbom_binary_scanner.scan(
        path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )


def test_real_elf_fixture_produces_no_crypto_evidence_but_scans_cleanly() -> None:
    result = _scan(FIXTURES / "libexample_elf_x86_64.so")
    assert result.files_scanned == 1
    assert result.evidence == ()
    assert any(c.flag is CoverageFlag.NATIVE_NO_CRYPTO_RESOLVED for c in result.coverage)


def test_real_upx_packed_fixture_is_flagged_packed() -> None:
    result = _scan(FIXTURES / "packed_upx_ls")
    assert any(c.flag is CoverageFlag.PACKER for c in result.coverage)
    # Either it was actually unpacked (upx on PATH) or honestly flagged as
    # unable to (upx missing) — never silent either way.
    unpacked = any("upx-unpacked" in c.detail for c in result.coverage if c.detail)
    tool_missing = any(c.flag is CoverageFlag.PACKER_UNPACK_TOOL_MISSING for c in result.coverage)
    extract_error = any(c.flag is CoverageFlag.EXTRACT_ERROR for c in result.coverage)
    assert tool_missing or extract_error or unpacked or result.files_scanned == 1


@pytest.mark.skipif(shutil.which("upx") is None, reason="upx not on PATH")
def test_real_upx_packed_fixture_is_unpacked_and_rescanned_for_real() -> None:
    result = _scan(FIXTURES / "packed_upx_ls")
    assert any(c.flag is CoverageFlag.PACKER for c in result.coverage)
    assert not any(c.flag is CoverageFlag.PACKER_UNPACK_TOOL_MISSING for c in result.coverage)
    # Re-scanned successfully: the unpacked ELF resolves real needed libraries.
    assert any(c.flag is CoverageFlag.LINKED_CRYPTO_LIBRARIES for c in result.coverage) or any(
        c.flag is CoverageFlag.NATIVE_NO_CRYPTO_RESOLVED for c in result.coverage
    )


def test_synthetic_protected_binary_is_blocked_before_any_native_tier_runs(
    tmp_path: Path,
) -> None:
    # Must actually route to NATIVE first (real ELF magic) — a protector
    # marker in a file the router can't identify at all would never reach
    # _analyze_native_bytes to be checked in the first place.
    protected = tmp_path / "protected.exe"
    protected.write_bytes(b"\x7fELF" + b"padding" + b".vmp0" + b"padding")

    result = _scan(protected)

    assert any(c.flag is CoverageFlag.ANALYSIS_BLOCKED for c in result.coverage)
    assert result.evidence == ()
    assert not any(c.flag is CoverageFlag.NATIVE_PRESENCE for c in result.coverage)


def test_zip_containing_an_unparseable_class_file_is_flagged_honestly(
    tmp_path: Path,
) -> None:
    # minor_version=0, major_version=52 (Java 8) at offset 4 — a real
    # classfile magic the router's CAFEBABE-disambiguation recognizes as
    # Java (not a plausible Mach-O fat-arch count), same pattern as
    # test_router.py's own classfile test — but the body past that isn't a
    # real constant pool, so classfile.py can't parse it.
    class_bytes = b"\xca\xfe\xba\xbe" + b"\x00\x00\x00\x34" + b"stub-body-bytes"
    archive = tmp_path / "app.jar"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("Foo.class", class_bytes)

    result = _scan(archive)

    assert any(c.flag is CoverageFlag.MANAGED_CLASS_PARSE_FAILED for c in result.coverage)
    assert result.evidence == ()


_MANAGED_FIXTURES = Path(__file__).parent.parent / "fixtures" / "managed"


def test_real_jvm_jar_produces_real_crypto_evidence_end_to_end(tmp_path: Path) -> None:
    """The same real bytecode shapes individually verified against
    CryptoUsage.class in test_resolver.py/test_reflection.py, now confirmed
    to survive being produced through the actual public scan() entry point,
    with cross-class resolution working across two separately-extracted
    `.class` files from the same jar (CryptoUsage.class calls
    getAlgorithmName() in the same class, and the inner AESMappings class
    ships alongside it) — plus the native-delegation link (nativeEncrypt +
    System.loadLibrary("nativecrypto"), no bundled .so in this jar) reported
    honestly rather than silently."""
    java_classes = _MANAGED_FIXTURES / "java_classes"
    archive = tmp_path / "app.jar"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(java_classes / "CryptoUsage.class", "CryptoUsage.class")
        zf.write(java_classes / "CryptoUsage$AESMappings.class", "CryptoUsage$AESMappings.class")

    result = _scan(archive)

    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "AES" in algorithm_names  # directCall() and divergentBranch()
    assert "DES" in algorithm_names  # fieldIndirection() — javac-inlined constant
    assert "RC4" in algorithm_names  # chainedGetter() — one-hop cross-method resolution

    reflection_target = "reflective class load (target unresolved)"
    reflection_findings = [
        e for e in result.evidence if hypothesis_name(e.hypothesis) == reflection_target
    ]
    assert len(reflection_findings) == 1  # reflectiveLookup(String name)

    assert any(
        c.flag is CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND for c in result.coverage
    )  # nativeEncrypt + loadLibrary("nativecrypto"), no bundled .so in this jar
    assert not any(c.flag is CoverageFlag.MANAGED_CLASS_PARSE_FAILED for c in result.coverage)


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_native_delegation_bridge_links_jvm_and_native_evidence_end_to_end(
    tmp_path: Path,
) -> None:
    """Real cross-module bridge (correlator rule 4): a jar bundling
    CryptoUsage.class (declares `nativeEncrypt` + `System.loadLibrary(
    "nativecrypto")`) alongside the real corpus `libsodium.a`, renamed to
    the expected `libnativecrypto.so` — routing is by magic bytes, so the
    archive member's given name doesn't need to match its real format, only
    what `System.loadLibrary`'s resolved name maps to on disk. Confirms the
    whole chain end to end: the delegation resolves (not "library not
    found"), the bundled library's real AES-NI evidence is produced, and
    the correlator actually links the two sides via
    `corroborating_evidence_ids` — not just that both got scanned
    independently."""
    java_classes = _MANAGED_FIXTURES / "java_classes"
    archive = tmp_path / "app.jar"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(java_classes / "CryptoUsage.class", "CryptoUsage.class")
        zf.write(java_classes / "CryptoUsage$AESMappings.class", "CryptoUsage$AESMappings.class")
        zf.write(_CORPUS_LIBSODIUM, "libnativecrypto.so")

    result = _scan(archive)

    assert any(c.flag is CoverageFlag.NATIVE_DELEGATION_RESOLVED for c in result.coverage)
    assert not any(
        c.flag is CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND for c in result.coverage
    )

    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "AES" in algorithm_names  # from libsodium's real AES-NI hardware evidence (N2)

    linked_assets = [a for a in result.assets if a.corroborating_evidence_ids]
    assert linked_assets, "expected at least one asset with a cross-module corroboration link"


def test_real_dotnet_assembly_produces_real_crypto_evidence_end_to_end() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoUsage.dll")
    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert algorithm_names == {"SHA256", "AES"}
    assert any(c.flag is CoverageFlag.DOTNET_NAME_DRIVEN_CRYPTO for c in result.coverage)


def test_real_dotnet_il_resolver_finds_name_driven_crypto_end_to_end() -> None:
    """The .NET IL phase's own real fixture (see
    test_dotnet_metadata.py's `CIL_FIXTURE` docstring): unlike
    CryptoUsage.dll above (declaration-only — CryptoConfig is referenced
    but never called with a resolvable argument), CryptoIl.dll's
    `CryptoConfig.CreateFromName(...)` call sites are real, resolvable
    method bodies — confirming the CIL disassembler + stack simulator +
    resolver chain survives the actual public `scan()` entry point, not
    just direct calls to `analyze_cil_methods()`."""
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert {"AES", "DES", "TripleDES", "SHA256"} <= algorithm_names
    assert any(e.detection_method == "cil-bytecode:name_driven_factory" for e in result.evidence)
    unresolved_details = [
        c.detail for c in result.coverage if c.flag is CoverageFlag.UNRESOLVED_CRYPTO_CALLS
    ]
    assert any(d is not None and "ParameterPassthrough" in d for d in unresolved_details)
    assert any(d is not None and "TooDeepChain" in d for d in unresolved_details)


def test_duplicate_file_inside_an_archive_is_deduped_not_rescanned(tmp_path: Path) -> None:
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("a/copy1.bin", b"identical content")
        zf.writestr("b/copy2.bin", b"identical content")

    result = _scan(archive)

    assert result.files_scanned == 1
    assert len(result.files_skipped) == 1


def test_scan_result_to_dict_round_trips_through_json() -> None:
    result = _scan(FIXTURES / "libexample_elf_x86_64.so")
    encoded = json.dumps(result.to_dict())
    decoded = json.loads(encoded)
    assert decoded["artifact_path"].endswith("libexample_elf_x86_64.so")
    assert decoded["files_scanned"] == 1


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_corpus_libsodium_produces_real_crypto_evidence_end_to_end() -> None:
    """The same evidence individually verified in Phase 3/4 (AES-NI, GHASH,
    the Curve25519 prime), now confirmed to survive being produced through
    the actual public scan() entry point rather than calling each analyzer
    module directly."""
    result = _scan(_CORPUS_LIBSODIUM)
    names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "AES" in names
    assert "GHASH" in names
    assert "curve25519" in names


# --- M5 (composition/library fingerprinting): end-to-end through scan() ---


@pytest.mark.skipif(
    not _CORPUS_WOLFSSL.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus` first",
)
def test_real_corpus_wolfssl_populates_provided_by_version_end_to_end() -> None:
    """`ProvidedBy.version` carries real third-party version data for the
    first time (grep-confirmed: `dotnet_metadata.py`'s one pre-existing
    `ProvidedBy(...)` call site always leaves `version` at its `""`
    default). The real, pinned wolfSSL v5.7.4-stable fixture is exactly at
    wolfSSL's real FIPS-203 ML-KEM cutover, so scanning it end to end
    through the public `scan()` entry point produces a real "ML-KEM
    provided by wolfSSL 5.7.4" LIBRARY_DECLARED finding, not a hand-built
    one."""
    result = _scan(_CORPUS_WOLFSSL)

    assert any(c.flag is CoverageFlag.LIBRARY_FINGERPRINT_RESOLVED for c in result.coverage)

    ml_kem_findings = [e for e in result.evidence if hypothesis_name(e.hypothesis) == "ML-KEM"]
    assert ml_kem_findings, "expected a LIBRARY_DECLARED ML-KEM finding from wolfSSL's fingerprint"
    provided_by = ml_kem_findings[0].provided_by
    assert provided_by is not None
    assert provided_by.name == "wolfSSL"
    assert provided_by.ecosystem == "native"
    assert provided_by.version == "5.7.4"


_REAL_BC_MANIFEST = (
    Path(__file__).parent.parent / "fixtures" / "managed" / "bcprov_jdk18on_1.78.1_MANIFEST.MF"
)


def test_bouncycastle_jar_manifest_is_fingerprinted_end_to_end(tmp_path: Path) -> None:
    """The JVM side of M5: a jar bundling the real, pinned
    ``bcprov-jdk18on-1.78.1.jar``'s own ``META-INF/MANIFEST.MF`` (see
    ``jvm_manifest.py``'s own test for how this fixture was obtained and
    verified) alongside an unrelated real `.class` file. Confirms
    `_find_manifest_sibling`/`analyze_composition` are actually reached
    through the public `scan()` entry point, not just unit-tested in
    isolation — the real manifest resolves `Bundle-Version: 1.78.1`, giving
    a real `LIBRARY_FINGERPRINT_RESOLVED` flag (BouncyCastle's own
    `capability_cutovers` stays empty this phase, so no LIBRARY_DECLARED
    algorithm evidence is expected — see library_profiles.py)."""
    java_classes = _MANAGED_FIXTURES / "java_classes"
    archive = tmp_path / "app.jar"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(java_classes / "CryptoUsage.class", "CryptoUsage.class")
        zf.writestr("META-INF/MANIFEST.MF", _REAL_BC_MANIFEST.read_bytes())

    result = _scan(archive)

    assert any(c.flag is CoverageFlag.LIBRARY_FINGERPRINT_RESOLVED for c in result.coverage)


def test_symbol_only_native_fixture_flags_version_unknown_not_resolved(tmp_path: Path) -> None:
    """A synthetic ELF containing a real OpenSSL symbol name but no version
    banner at all -- the honestly-weaker `LIBRARY_PRESENCE_VERSION_UNKNOWN`
    flag fires instead of `LIBRARY_FINGERPRINT_RESOLVED`, mirroring N2/N3's
    own tiered-honesty pattern."""
    native = tmp_path / "libexample.so"
    # NUL-delimited, as in a real string table: symbols match as whole names.
    native.write_bytes(b"\x7fELF" + b"padding" * 4 + b"\x00EVP_EncryptUpdate\x00" + b"padding" * 4)

    result = _scan(native)

    assert any(c.flag is CoverageFlag.LIBRARY_PRESENCE_VERSION_UNKNOWN for c in result.coverage)
    assert not any(c.flag is CoverageFlag.LIBRARY_FINGERPRINT_RESOLVED for c in result.coverage)


# --- M0 hardening: real .deb/.rpm/.iso/container-image end-to-end scans ---

_PACKAGES = Path(__file__).parent.parent / "fixtures" / "packages"


def test_real_deb_scans_end_to_end_through_the_public_api() -> None:
    result = _scan(_PACKAGES / "testpkg.deb")
    assert any(c.flag is CoverageFlag.DEB_PACKAGE for c in result.coverage)
    assert result.files_scanned > 1  # debian-binary + control.tar.* + data.tar.* contents


def test_real_rpm_scans_end_to_end_through_the_public_api() -> None:
    pytest.importorskip("rpmfile")
    result = _scan(_PACKAGES / "testpkg.rpm")
    assert any(c.flag is CoverageFlag.RPM_PACKAGE for c in result.coverage)
    assert result.files_scanned >= 1


def test_real_iso_scans_end_to_end_through_the_public_api() -> None:
    pytest.importorskip("pycdlib")
    result = _scan(_PACKAGES / "testfixture.iso")
    assert any(c.flag is CoverageFlag.ISO_IMAGE for c in result.coverage)
    assert result.files_scanned >= 2  # hello.txt + subdir/nested.txt


def test_real_container_image_scans_end_to_end_through_the_public_api() -> None:
    result = _scan(_PACKAGES / "testimage.tar")
    assert any(c.flag is CoverageFlag.CONTAINER_IMAGE for c in result.coverage)
    assert result.files_scanned > 1  # manifest.json + at least one blob layer


# --- M1 hardening: real Android DEX bytecode, end to end ---

_REAL_DEX = Path(__file__).parent.parent / "fixtures" / "native" / "classes.dex"


def test_real_dex_inside_an_apk_produces_real_crypto_evidence_end_to_end(
    tmp_path: Path,
) -> None:
    """Gap-closure roadmap Phase 1: the same real bytecode shapes
    individually verified in test_dex_resolver.py against real Dalvik
    bytecode (compiled from the same CryptoUsage.java source the JVM
    resolver's own tests use, via `javac`+`d8`), now confirmed to survive
    being produced through the actual public scan() entry point. An APK is
    just a zip — no APK-specific extraction logic exists or is needed."""
    archive = tmp_path / "app.apk"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(_REAL_DEX, "classes.dex")

    result = _scan(archive)

    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "AES" in algorithm_names  # directCall() and divergentBranch()
    assert "DES" in algorithm_names  # fieldIndirection() — d8-inlined constant
    assert "RC4" in algorithm_names  # chainedGetter() — one-hop cross-method resolution
    assert not any(c.flag is CoverageFlag.UNRECOGNIZED_FORMAT for c in result.coverage)
    assert not any(c.flag is CoverageFlag.ANDROID_LIB_MISSING for c in result.coverage)


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_dex_native_delegation_bridge_links_dex_and_native_evidence_end_to_end(
    tmp_path: Path,
) -> None:
    """The DEX analogue of
    test_native_delegation_bridge_links_jvm_and_native_evidence_end_to_end:
    CryptoUsage's `nativeEncrypt` + `System.loadLibrary("nativecrypto")`
    (now compiled to real Dalvik bytecode) alongside the real corpus
    `libsodium.a`, renamed to the expected `libnativecrypto.so` — confirms
    the managed-to-native bridge (correlator rule 4) works identically for
    the DEX side without any correlator changes, exactly as designed."""
    archive = tmp_path / "app.apk"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(_REAL_DEX, "classes.dex")
        zf.write(_CORPUS_LIBSODIUM, "libnativecrypto.so")

    result = _scan(archive)

    assert any(c.flag is CoverageFlag.NATIVE_DELEGATION_RESOLVED for c in result.coverage)
    assert not any(
        c.flag is CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND for c in result.coverage
    )


def test_dex_degrades_honestly_when_androguard_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same optional-dependency degrade pattern as
    test_rpm_degrades_honestly_when_rpmfile_is_missing: a `classes.dex` is
    still routed and recognized, but analysis honestly reports
    ANDROID_LIB_MISSING rather than crashing or silently finding nothing
    when the `android` extra isn't installed."""
    import importlib.util

    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, *args: object, **kwargs: object) -> object:
        if name == "androguard":
            return None
        return real_find_spec(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)

    archive = tmp_path / "app.apk"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(_REAL_DEX, "classes.dex")

    result = _scan(archive)

    assert any(c.flag is CoverageFlag.ANDROID_LIB_MISSING for c in result.coverage)
    assert result.evidence == ()


# --- M4: artifact/config scanner, end to end ---

_ARTIFACT_CONFIG_FIXTURES = Path(__file__).parent.parent / "fixtures" / "artifact_config"


def test_real_cert_and_keystore_directory_produces_material_assets_end_to_end(
    tmp_path: Path,
) -> None:
    """The first end-to-end scan whose `ScanResult.assets` contains real
    certificate/related-crypto-material assets, not just algorithm ones —
    a zip bundling the real self-signed certificate fixture and the real
    (password-protected) PKCS12 keystore fixture."""
    archive = tmp_path / "certs.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(_ARTIFACT_CONFIG_FIXTURES / "self_signed_cert.pem", "cert.pem")
        zf.write(_ARTIFACT_CONFIG_FIXTURES / "self_signed.p12", "keystore.p12")

    result = _scan(archive)

    from cbom_binary_scanner._internal.evidence import CertificateMaterial

    cert_hypotheses = [
        a.hypothesis for a in result.assets if isinstance(a.hypothesis, CertificateMaterial)
    ]
    assert len(cert_hypotheses) == 1
    assert cert_hypotheses[0].subject_name == "O=TestOrg,CN=test.example.com"

    # The bundled .p12 has no password supplied during an unattended scan —
    # honestly degrades, doesn't silently drop the file.
    assert any(c.flag is CoverageFlag.KEYSTORE_PASSWORD_REQUIRED for c in result.coverage)


_MANAGED_CRYPTO_USAGE_CLASS = (
    Path(__file__).parent.parent / "fixtures" / "managed" / "java_classes" / "CryptoUsage.class"
)


def test_java_security_disabled_algorithm_downgrades_a_contradicted_usage_claim(
    tmp_path: Path,
) -> None:
    """End-to-end correlator rule 3: a real `java.security` excerpt
    disabling RC4 (among others — see `java_security_excerpt.txt`), bundled
    in the same archive as the real `CryptoUsage.class` fixture (whose
    `chainedGetter` method independently resolves to a real
    `Cipher.getInstance("RC4")` call-site finding — see
    `test_resolver.py`). Compares against an otherwise-identical scan with
    no policy file present to confirm the RC4 asset's confidence is
    downgraded specifically *because of* the contradiction, not for any
    other reason."""
    from cbom_binary_scanner._internal.evidence import SpecificAlgorithm

    with_policy = tmp_path / "app_with_policy.jar"
    with zipfile.ZipFile(with_policy, "w") as zf:
        zf.write(_ARTIFACT_CONFIG_FIXTURES / "java_security_excerpt.txt", "java.security")
        zf.write(_MANAGED_CRYPTO_USAGE_CLASS, "CryptoUsage.class")

    without_policy = tmp_path / "app_without_policy.jar"
    with zipfile.ZipFile(without_policy, "w") as zf:
        zf.write(_MANAGED_CRYPTO_USAGE_CLASS, "CryptoUsage.class")

    def _rc4_confidence(result: cbom_binary_scanner.ScanResult) -> Confidence:
        (rc4_asset,) = [
            a
            for a in result.assets
            if isinstance(a.hypothesis, SpecificAlgorithm) and a.hypothesis.name == "RC4"
        ]
        return rc4_asset.confidence

    contradicted_confidence = _rc4_confidence(_scan(with_policy))
    uncontradicted_confidence = _rc4_confidence(_scan(without_policy))

    assert CONFIDENCE_ORDER.index(contradicted_confidence) < CONFIDENCE_ORDER.index(
        uncontradicted_confidence
    )
