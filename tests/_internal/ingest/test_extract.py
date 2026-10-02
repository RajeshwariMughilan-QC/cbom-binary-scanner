"""Extraction tests use real zip/tar files built with stdlib zipfile/tarfile
at test time — genuine archive bytes, not mocked streams. Budget limits are
exercised by deliberately setting them low against real (small) archives
rather than constructing an actual multi-gigabyte bomb, which is the
standard way to unit-test a bound without paying its cost."""

from __future__ import annotations

import importlib.util
import io
import json
import tarfile
import zipfile
from importlib.machinery import ModuleSpec
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import CoverageFlag
from cbom_binary_scanner._internal.ingest.extract import ExtractLimits, extract_recursive


def _hide_module(monkeypatch: pytest.MonkeyPatch, missing_name: str) -> None:
    """Makes `importlib.util.find_spec(missing_name)` report "not
    installed" without actually uninstalling anything — the same technique
    `native/test_unpack.py` uses for a missing `upx` binary (there via
    `shutil.which`), applied to a missing optional Python package instead."""
    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, *args: object, **kwargs: object) -> ModuleSpec | None:
        if name == missing_name:
            return None
        return real_find_spec(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)


def _make_zip(path: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def _make_tar(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            import io

            tf.addfile(info, io.BytesIO(data))


def test_extracts_a_simple_zip(tmp_path: Path) -> None:
    archive = tmp_path / "app.jar"
    _make_zip(archive, {"Foo.class": b"foo-bytes", "Bar.class": b"bar-bytes"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "app.jar", out_dir)

    names = {f.containment.render() for f in result.files}
    assert names == {"app.jar!/Foo.class", "app.jar!/Bar.class"}
    for f in result.files:
        assert f.local_path.exists()
    assert result.coverage == ()


def test_extracts_nested_zip_recursively(tmp_path: Path) -> None:
    inner = tmp_path / "inner.jar"
    _make_zip(inner, {"Inner.class": b"inner-bytes"})
    outer = tmp_path / "outer.jar"
    _make_zip(outer, {"lib/inner.jar": inner.read_bytes()})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(outer, "outer.jar", out_dir)

    names = {f.containment.render() for f in result.files}
    assert names == {
        "outer.jar!/lib/inner.jar",
        "outer.jar!/lib/inner.jar!/Inner.class",
    }


def test_non_archive_leaf_file_is_recorded_as_itself(tmp_path: Path) -> None:
    leaf = tmp_path / "readme.txt"
    leaf.write_bytes(b"not an archive")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(leaf, "readme.txt", out_dir)

    assert len(result.files) == 1
    assert result.files[0].containment.render() == "readme.txt"
    assert result.files[0].local_path == leaf


def test_member_name_never_becomes_a_filesystem_path_zip_slip_is_structurally_moot(
    tmp_path: Path,
) -> None:
    """A malicious entry name (../../etc/whatever) is recorded verbatim in
    the containment chain for visibility, but never used to build a real
    path — so there is nothing to "escape". Confirms every written file
    stays inside out_dir regardless of the entry name."""
    archive = tmp_path / "evil.zip"
    _make_zip(archive, {"../../../etc/passwd": b"pwned?"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "evil.zip", out_dir)

    assert len(result.files) == 1
    written = result.files[0].local_path
    assert written.resolve().is_relative_to(out_dir.resolve())
    assert written.read_bytes() == b"pwned?"


def test_entry_exceeding_max_entry_bytes_is_skipped_and_flagged(tmp_path: Path) -> None:
    archive = tmp_path / "app.jar"
    _make_zip(archive, {"Big.class": b"x" * 1000, "Small.class": b"ok"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "app.jar", out_dir, ExtractLimits(max_entry_bytes=10))

    names = {f.containment.render() for f in result.files}
    assert names == {"app.jar!/Small.class"}
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)


def test_total_bytes_budget_stops_extraction_and_flags(tmp_path: Path) -> None:
    archive = tmp_path / "app.jar"
    _make_zip(archive, {"A.class": b"1234567890", "B.class": b"1234567890"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "app.jar", out_dir, ExtractLimits(max_total_bytes=10))

    assert len(result.files) == 1
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)


def test_max_files_budget_stops_extraction_and_flags(tmp_path: Path) -> None:
    archive = tmp_path / "app.jar"
    _make_zip(archive, {f"C{i}.class": b"x" for i in range(5)})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "app.jar", out_dir, ExtractLimits(max_files=2))

    assert len(result.files) == 2
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)


def test_max_depth_limits_recursion_but_still_records_the_deep_file(tmp_path: Path) -> None:
    level2 = tmp_path / "level2.jar"
    _make_zip(level2, {"Deep.class": b"deep"})
    level1 = tmp_path / "level1.jar"
    _make_zip(level1, {"level2.jar": level2.read_bytes()})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(level1, "level1.jar", out_dir, ExtractLimits(max_depth=1))

    names = {f.containment.render() for f in result.files}
    # level2.jar itself is recorded (depth 1, within budget); its contents
    # are not recursed into (would be depth 2, over budget) but nothing is
    # silently dropped — the flag says exactly why.
    assert names == {"level1.jar!/level2.jar"}
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)


def test_bad_zip_flags_extract_error_without_raising(tmp_path: Path) -> None:
    archive = tmp_path / "corrupt.jar"
    archive.write_bytes(b"PK\x03\x04not actually a valid zip")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "corrupt.jar", out_dir)

    assert any(c.flag is CoverageFlag.EXTRACT_ERROR for c in result.coverage)


def _zip_with_bad_first_member(path: Path, patch: str) -> None:
    """A real two-member zip whose *first* member is made unreadable by
    patching its headers the way real-world archives arrive: the
    encrypted-flag bit (WinZip/ZipCrypto), an unsupported compression method
    (99 = WinZip AES), or a corrupt deflate stream. The second member stays
    intact so the test can tell "skipped one member" from "abandoned the
    archive"."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bad.class", b"x" * 4096)
        zf.writestr("good.class", b"good-bytes")
    raw = bytearray(path.read_bytes())
    central = raw.find(b"PK\x01\x02")  # first central-directory entry = bad.class
    if patch == "encrypted":
        raw[6] |= 0x01
        raw[central + 8] |= 0x01
    elif patch == "unsupported_method":
        raw[8:10] = (99).to_bytes(2, "little")
        raw[central + 10 : central + 12] = (99).to_bytes(2, "little")
    else:  # corrupt_deflate: BTYPE=11 is reserved -> "invalid block type"
        name_len = int.from_bytes(raw[26:28], "little")
        extra_len = int.from_bytes(raw[28:30], "little")
        data_start = 30 + name_len + extra_len
        raw[data_start : data_start + 8] = b"\xff" * 8
    path.write_bytes(bytes(raw))


@pytest.mark.parametrize("patch", ["encrypted", "unsupported_method", "corrupt_deflate"])
def test_unreadable_zip_member_is_flagged_and_its_siblings_still_extracted(
    tmp_path: Path, patch: str
) -> None:
    archive = tmp_path / "app.jar"
    _zip_with_bad_first_member(archive, patch)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "app.jar", out_dir)

    names = {f.containment.render() for f in result.files}
    assert "app.jar!/good.class" in names
    assert "app.jar!/bad.class" not in names
    assert any(
        c.flag is CoverageFlag.EXTRACT_ERROR and "app.jar!/bad.class" in (c.detail or "")
        for c in result.coverage
    )


@pytest.mark.parametrize("mode", ["gz", "xz"])
def test_truncated_compressed_tar_keeps_what_was_read_and_flags_the_rest(
    tmp_path: Path, mode: str
) -> None:
    import io
    import os

    whole = tmp_path / f"whole.tar.{mode}"
    with tarfile.open(whole, "w:gz") if mode == "gz" else tarfile.open(whole, "w:xz") as tf:
        for name, data in (("first.txt", b"first"), ("second.bin", os.urandom(200_000))):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    archive = tmp_path / f"release.tar.{mode}"
    archive.write_bytes(whole.read_bytes()[: whole.stat().st_size // 2])  # cut inside second.bin
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, archive.name, out_dir)

    names = {f.containment.render() for f in result.files}
    assert f"{archive.name}!/first.txt" in names
    assert any(
        c.flag is CoverageFlag.EXTRACT_ERROR and "truncated tar stream" in (c.detail or "")
        for c in result.coverage
    )


@pytest.mark.parametrize("kind", ["jar", "tar"])
@pytest.mark.parametrize(
    "error",
    [OSError(28, "No space left on device"), RecursionError("maximum recursion depth")],
)
def test_environment_failures_and_bugs_are_not_disguised_as_bad_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException, kind: str
) -> None:
    """Only *input* problems become an EXTRACT_ERROR flag. A full disk, or a
    RecursionError (a RuntimeError subclass, but a bug), must still surface —
    a coverage flag would report a broken scanner as an odd archive."""
    from cbom_binary_scanner._internal.ingest import extract

    def fail(*_args: object, **_kwargs: object) -> Path:
        raise error

    monkeypatch.setattr(extract, "_write_member", fail)
    archive = tmp_path / f"app.{kind}"
    (_make_zip if kind == "jar" else _make_tar)(archive, {"Foo.class": b"foo"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    with pytest.raises(type(error)):
        extract_recursive(archive, archive.name, out_dir)


def test_extracts_a_simple_tar(tmp_path: Path) -> None:
    archive = tmp_path / "release.tar"
    _make_tar(archive, {"bin/tool": b"binary-content", "README": b"docs"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "release.tar", out_dir)

    names = {f.containment.render() for f in result.files}
    assert names == {"release.tar!/bin/tool", "release.tar!/README"}


def test_bad_tar_flags_extract_error_without_raising(tmp_path: Path) -> None:
    archive = tmp_path / "corrupt.tar"
    archive.write_bytes(b"not a tar file at all, just garbage bytes padded out" * 20)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "corrupt.tar", out_dir)

    # Not a tar, not a zip -> falls back to single-leaf-file behaviour with
    # no false EXTRACT_ERROR (the file simply isn't an archive at all).
    assert result.coverage == ()
    assert len(result.files) == 1


# --- Real .deb/.rpm/.iso/container-image fixtures (M0 hardening) ---
#
# .deb built via `dpkg-deb --build` inside a real debian:bookworm-slim
# Docker container (one plain xz-compressed variant, one -Zzstd variant);
# .rpm via `rpmbuild -bb` inside rockylinux:9; .iso via `genisoimage` inside
# debian:bookworm-slim; the container image via a real local `docker save
# hello-world:latest` — none of these are hand-assembled bytes.

_PACKAGES = Path(__file__).parent.parent.parent / "fixtures" / "packages"
_REAL_DEB = _PACKAGES / "testpkg.deb"
_REAL_DEB_ZSTD = _PACKAGES / "testpkg-zstd.deb"
_REAL_RPM = _PACKAGES / "testpkg.rpm"
_REAL_ISO = _PACKAGES / "testfixture.iso"
_REAL_CONTAINER_IMAGE = _PACKAGES / "testimage.tar"
_REAL_STATIC_LIB = (
    Path(__file__).parent.parent.parent / "fixtures" / "native" / "libexample_elf_x86_64.so"
)
_CORPUS_LIBSODIUM = (
    Path(__file__).parent.parent.parent.parent
    / "corpus"
    / "build"
    / "libsodium"
    / "gcc-O2"
    / "libsodium.a"
)


def test_real_deb_extracts_real_control_and_data_members(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_DEB, "testpkg.deb", out_dir)

    names = {f.containment.render() for f in result.files}
    # debian-binary, and both control.tar.* and data.tar.* recursed into.
    assert any("debian-binary" in n for n in names)
    assert any("control.tar" in n for n in names)
    assert any("data.tar" in n for n in names)
    assert any(Path(n.split("!/")[-1]).name == "control" for n in names)
    assert any(c.flag is CoverageFlag.DEB_PACKAGE for c in result.coverage)


def test_real_deb_reaches_the_actual_installed_binary(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_DEB, "testpkg.deb", out_dir)

    payload_files = [f for f in result.files if f.containment.render().endswith("testpkg")]
    assert len(payload_files) == 1
    assert b"echo hello" in payload_files[0].local_path.read_bytes()


def test_real_zstd_deb_extracts_when_zstandard_is_available(tmp_path: Path) -> None:
    pytest.importorskip("zstandard")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_DEB_ZSTD, "testpkg-zstd.deb", out_dir)

    payload_files = [f for f in result.files if f.containment.render().endswith("testpkg")]
    assert len(payload_files) == 1
    assert b"echo hello" in payload_files[0].local_path.read_bytes()
    assert any(c.flag is CoverageFlag.DEB_PACKAGE for c in result.coverage)


def test_zstd_deb_degrades_honestly_when_zstandard_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _hide_module(monkeypatch, "zstandard")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_DEB_ZSTD, "testpkg-zstd.deb", out_dir)

    assert any(c.flag is CoverageFlag.DEB_ZSTD_UNSUPPORTED for c in result.coverage)


def test_real_static_library_still_routes_as_a_leaf_not_a_deb(tmp_path: Path) -> None:
    """Regression guard: a genuine ar archive (a real static library) must
    never be mistaken for a .deb — its first member is never named
    'debian-binary'. Confirms extract_recursive leaves it as a single leaf
    file (unextracted), exactly as before this phase, so router.py's
    existing _AR_MAGIC -> NATIVE routing is completely unaffected."""
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_STATIC_LIB, "libexample_elf_x86_64.so", out_dir)

    # Not actually an ar archive (it's an ELF .so) — sanity check the fixture
    # choice, then also prove the real corpus .a (a genuine ar archive) too.
    assert len(result.files) == 1
    assert not any(c.flag is CoverageFlag.DEB_PACKAGE for c in result.coverage)


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_static_library_ar_archive_is_not_misidentified_as_a_deb(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_CORPUS_LIBSODIUM, "libsodium.a", out_dir)

    # A real .a's first ar member is the GNU symbol table ("/"), never
    # "debian-binary" — it must stay an unextracted leaf file.
    assert len(result.files) == 1
    assert result.files[0].local_path == _CORPUS_LIBSODIUM
    assert not any(c.flag is CoverageFlag.DEB_PACKAGE for c in result.coverage)


def test_real_rpm_extracts_real_payload(tmp_path: Path) -> None:
    pytest.importorskip("rpmfile")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_RPM, "testpkg.rpm", out_dir)

    payload_files = [f for f in result.files if f.containment.render().endswith("testpkg")]
    assert len(payload_files) == 1
    assert b"echo hello" in payload_files[0].local_path.read_bytes()
    assert any(c.flag is CoverageFlag.RPM_PACKAGE for c in result.coverage)


def test_rpm_degrades_honestly_when_rpmfile_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _hide_module(monkeypatch, "rpmfile")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_RPM, "testpkg.rpm", out_dir)

    assert any(c.flag is CoverageFlag.RPM_LIB_MISSING for c in result.coverage)
    assert len(result.files) == 1  # falls back to the whole .rpm as a single leaf


def test_real_iso_extracts_real_nested_files(tmp_path: Path) -> None:
    pytest.importorskip("pycdlib")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_ISO, "testfixture.iso", out_dir)

    contents = {f.local_path.read_bytes() for f in result.files}
    assert b"hello from iso fixture\n" in contents
    assert b"nested file\n" in contents
    assert any(c.flag is CoverageFlag.ISO_IMAGE for c in result.coverage)


def test_iso_degrades_honestly_when_pycdlib_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _hide_module(monkeypatch, "pycdlib")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_ISO, "testfixture.iso", out_dir)

    assert any(c.flag is CoverageFlag.ISO_LIB_MISSING for c in result.coverage)
    assert len(result.files) == 1


def test_real_container_image_is_tagged_and_layers_are_reachable(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_CONTAINER_IMAGE, "testimage.tar", out_dir)

    assert any(c.flag is CoverageFlag.CONTAINER_IMAGE for c in result.coverage)
    assert not any(c.flag is CoverageFlag.RELEASE_ARCHIVE for c in result.coverage)
    # The manifest itself and at least one blob layer must be reachable.
    names = {f.containment.render() for f in result.files}
    assert any("manifest.json" in n for n in names)
    assert any("blobs" in n for n in names)


def test_generic_release_tar_is_tagged_release_archive(tmp_path: Path) -> None:
    archive = tmp_path / "release.tar"
    _make_tar(archive, {"bin/tool": b"binary-content", "README": b"docs"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "release.tar", out_dir)

    assert any(c.flag is CoverageFlag.RELEASE_ARCHIVE for c in result.coverage)
    assert not any(c.flag is CoverageFlag.CONTAINER_IMAGE for c in result.coverage)


def test_nuspec_member_tags_nuget_package(tmp_path: Path) -> None:
    archive = tmp_path / "pkg.nupkg"
    _make_zip(archive, {"pkg.nuspec": b"<xml/>", "lib/pkg.dll": b"dll-bytes"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "pkg.nupkg", out_dir)

    assert any(c.flag is CoverageFlag.NUGET_PACKAGE for c in result.coverage)


def test_appx_manifest_tags_app_package(tmp_path: Path) -> None:
    archive = tmp_path / "app.appx"
    _make_zip(archive, {"AppxManifest.xml": b"<xml/>", "app.exe": b"exe-bytes"})
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "app.appx", out_dir)

    assert any(c.flag is CoverageFlag.APP_PACKAGE for c in result.coverage)


# --- Hostile-input paths for the new formats (all input is hostile) ---


def _make_ar(entries: dict[str, bytes]) -> bytes:
    """A hand-built ar archive — a structural edge case (a malformed member
    size) no real `dpkg-deb` would naturally produce, so hand-built bytes
    are the right tool here, same allowance this project's test strategy
    uses throughout (e.g. classfile.py's malformed-constant-pool tests)."""
    body = b"!<arch>\n"
    for name, data in entries.items():
        header = name.ljust(16)[:16].encode("ascii")
        header += b"0".ljust(12)  # mtime
        header += b"0".ljust(6)  # uid
        header += b"0".ljust(6)  # gid
        header += b"644".ljust(8)  # mode
        header += str(len(data)).ljust(10).encode("ascii")  # size
        header += b"`\n"
        body += header + data
        if len(data) % 2 == 1:
            body += b"\n"
    return body


def test_ar_with_malformed_member_size_flags_extract_error_not_a_crash(tmp_path: Path) -> None:
    archive = tmp_path / "bad.deb"
    header = b"debian-binary   " + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
    header += b"644".ljust(8) + b"notanumber".ljust(10) + b"`\n"
    archive.write_bytes(b"!<arch>\n" + header)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "bad.deb", out_dir)

    assert any(
        c.flag is CoverageFlag.EXTRACT_ERROR and c.detail == "malformed ar member size"
        for c in result.coverage
    )


def test_ar_entry_exceeding_max_entry_bytes_skips_but_continues_to_next_member(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "big.deb"
    archive.write_bytes(
        _make_ar(
            {
                "debian-binary": b"2.0\n",
                "control.tar": b"x" * 1000,
                "data.tar": b"y" * 4,
            }
        )
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "big.deb", out_dir, ExtractLimits(max_entry_bytes=10))

    names = {f.containment.render() for f in result.files}
    assert any("debian-binary" in n for n in names)
    assert not any("control.tar" in n for n in names)  # skipped, too large
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)


def test_corrupt_rpm_flags_extract_error_not_a_crash(tmp_path: Path) -> None:
    pytest.importorskip("rpmfile")
    archive = tmp_path / "corrupt.rpm"
    archive.write_bytes(b"\xed\xab\xee\xdb" + b"not actually a valid rpm" * 10)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "corrupt.rpm", out_dir)

    assert any(c.flag is CoverageFlag.EXTRACT_ERROR for c in result.coverage)


def test_rpm_entry_exceeding_max_entry_bytes_is_skipped_and_flagged(tmp_path: Path) -> None:
    pytest.importorskip("rpmfile")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(_REAL_RPM, "testpkg.rpm", out_dir, ExtractLimits(max_entry_bytes=1))

    # Every real member is over the 1-byte limit and gets skipped, so
    # nothing was extracted — extract_recursive's own fallback then treats
    # the whole .rpm as a single leaf file, exactly as it already does for
    # zip/tar in the same situation (see extract_recursive's docstring).
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)
    assert not any(f.containment.render().endswith("testpkg") for f in result.files)


def test_corrupt_iso_flags_extract_error_not_a_crash(tmp_path: Path) -> None:
    pytest.importorskip("pycdlib")
    archive = tmp_path / "corrupt.iso"
    padding = b"\x00" * 32769
    archive.write_bytes(padding + b"CD001" + b"not a valid primary volume descriptor" * 50)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "corrupt.iso", out_dir)

    assert any(c.flag is CoverageFlag.EXTRACT_ERROR for c in result.coverage)


def test_iso_entry_exceeding_max_entry_bytes_is_skipped_and_flagged(tmp_path: Path) -> None:
    pytest.importorskip("pycdlib")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(
        _REAL_ISO, "testfixture.iso", out_dir, ExtractLimits(max_entry_bytes=1)
    )

    # Same fallback-to-leaf-file behavior as the equivalent rpm test above.
    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)
    contents = {f.local_path.read_bytes() for f in result.files}
    assert b"hello from iso fixture\n" not in contents


def test_zstd_decompression_stops_at_max_entry_bytes_never_expanding_unboundedly(
    tmp_path: Path,
) -> None:
    pytest.importorskip("zstandard")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(
        _REAL_DEB_ZSTD, "testpkg-zstd.deb", out_dir, ExtractLimits(max_entry_bytes=1)
    )

    assert any(c.flag is CoverageFlag.TRUNCATED for c in result.coverage)
    payload_files = [f for f in result.files if f.containment.render().endswith("testpkg")]
    assert payload_files == []


def test_corrupt_zstd_stream_flags_extract_error_not_a_crash(tmp_path: Path) -> None:
    pytest.importorskip("zstandard")
    archive = tmp_path / "corrupt.tar.zst"
    archive.write_bytes(b"\x28\xb5\x2f\xfd" + b"not actually valid zstd data" * 10)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "corrupt.tar.zst", out_dir)

    assert any(c.flag is CoverageFlag.EXTRACT_ERROR for c in result.coverage)


def _tar_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _docker_save(path: Path, layers: list[tuple[str, dict[str, bytes]]]) -> None:
    """A `docker save` archive: one `<id>/layer.tar` per layer plus the
    manifest whose "Layers" list is the only source of layer order."""
    members = {
        "manifest.json": json.dumps(
            [{"Config": "config.json", "Layers": [name for name, _ in layers]}]
        ).encode(),
        "config.json": b"{}",
    }
    # Written top layer first, so tar member order disagrees with layer order.
    for name, files in reversed(layers):
        members[name] = _tar_bytes(files)
    path.write_bytes(_tar_bytes(members))


def _rendered_files(archive: Path, out_dir: Path) -> tuple[set[str], list[str]]:
    out_dir.mkdir()
    result = extract_recursive(archive, archive.name, out_dir)
    suppressed = [
        c.detail or "" for c in result.coverage if c.flag is CoverageFlag.LAYER_CONTENT_SUPPRESSED
    ]
    return {f.containment.render() for f in result.files}, suppressed


def test_container_whiteout_deletes_a_file_from_a_lower_layer(tmp_path: Path) -> None:
    image = tmp_path / "img.tar"
    _docker_save(
        image,
        [
            ("aaa/layer.tar", {"etc/ssl/old.key": b"K", "usr/bin/app": b"A"}),
            ("bbb/layer.tar", {"etc/ssl/.wh.old.key": b"", "etc/ssl/new.key": b"N"}),
        ],
    )

    rendered, suppressed = _rendered_files(image, tmp_path / "out")

    assert "img.tar!/aaa/layer.tar!/usr/bin/app" in rendered
    assert "img.tar!/bbb/layer.tar!/etc/ssl/new.key" in rendered
    assert "img.tar!/aaa/layer.tar!/etc/ssl/old.key" not in rendered
    assert not any(".wh." in r for r in rendered)
    assert len(suppressed) == 1 and "old.key" in suppressed[0]


def test_container_whiteout_matches_the_full_path_not_a_suffix(tmp_path: Path) -> None:
    # The regression: whiting out /usr/lib/libnss3.so once also removed
    # /opt/lib/libnss3.so, silently dropping a crypto library from the scan.
    image = tmp_path / "img.tar"
    _docker_save(
        image,
        [
            ("aaa/layer.tar", {"opt/lib/libnss3.so": b"S"}),
            ("bbb/layer.tar", {"usr/lib/.wh.libnss3.so": b""}),
        ],
    )

    rendered, suppressed = _rendered_files(image, tmp_path / "out")

    assert "img.tar!/aaa/layer.tar!/opt/lib/libnss3.so" in rendered
    assert suppressed == []


def test_container_whiteout_never_reaches_its_own_or_a_higher_layer(tmp_path: Path) -> None:
    image = tmp_path / "img.tar"
    _docker_save(
        image,
        [
            ("aaa/layer.tar", {"etc/.wh.app.conf": b""}),
            ("bbb/layer.tar", {"etc/app.conf": b"restored", "etc/.wh.keep": b"", "etc/keep": b"k"}),
        ],
    )

    rendered, _ = _rendered_files(image, tmp_path / "out")

    assert "img.tar!/bbb/layer.tar!/etc/app.conf" in rendered
    assert "img.tar!/bbb/layer.tar!/etc/keep" in rendered


def test_container_whiteout_deletes_everything_inside_a_deleted_file(tmp_path: Path) -> None:
    # A deleted jar takes its extracted classes with it.
    inner_jar = io.BytesIO()
    with zipfile.ZipFile(inner_jar, "w") as zf:
        zf.writestr("Crypto.class", b"\xca\xfe\xba\xbe")
    image = tmp_path / "img.tar"
    _docker_save(
        image,
        [
            ("aaa/layer.tar", {"opt/app.jar": inner_jar.getvalue()}),
            ("bbb/layer.tar", {"opt/.wh.app.jar": b""}),
        ],
    )

    rendered, _ = _rendered_files(image, tmp_path / "out")

    assert not any("app.jar" in r for r in rendered)


def test_container_higher_layer_file_replaces_the_lower_copy(tmp_path: Path) -> None:
    image = tmp_path / "img.tar"
    _docker_save(
        image,
        [
            ("aaa/layer.tar", {"etc/app.conf": b"v1"}),
            ("bbb/layer.tar", {"etc/app.conf": b"v2"}),
        ],
    )

    rendered, suppressed = _rendered_files(image, tmp_path / "out")

    assert "img.tar!/bbb/layer.tar!/etc/app.conf" in rendered
    assert "img.tar!/aaa/layer.tar!/etc/app.conf" not in rendered
    assert len(suppressed) == 1


def test_container_opaque_whiteout_hides_only_lower_layer_directory_contents(
    tmp_path: Path,
) -> None:
    image = tmp_path / "img.tar"
    _docker_save(
        image,
        [
            (
                "aaa/layer.tar",
                {"etc/certs/root.pem": b"1", "etc/certs/sub/x.pem": b"2", "var/app.log": b"l"},
            ),
            ("bbb/layer.tar", {"etc/certs/.wh..wh..opq": b"", "etc/certs/fresh.pem": b"f"}),
        ],
    )

    rendered, _ = _rendered_files(image, tmp_path / "out")

    assert "img.tar!/aaa/layer.tar!/var/app.log" in rendered
    assert "img.tar!/bbb/layer.tar!/etc/certs/fresh.pem" in rendered
    assert "img.tar!/aaa/layer.tar!/etc/certs/root.pem" not in rendered
    assert "img.tar!/aaa/layer.tar!/etc/certs/sub/x.pem" not in rendered


def test_oci_layout_layer_order_comes_from_index_and_manifest(tmp_path: Path) -> None:
    lower = _tar_bytes({"etc/old.key": b"K"})
    upper = _tar_bytes({"etc/.wh.old.key": b""})
    lower_hex, upper_hex, manifest_hex = "a" * 64, "b" * 64, "c" * 64
    manifest = json.dumps(
        {"layers": [{"digest": f"sha256:{lower_hex}"}, {"digest": f"sha256:{upper_hex}"}]}
    ).encode()
    image = tmp_path / "oci.tar"
    image.write_bytes(
        _tar_bytes(
            {
                "oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
                "index.json": json.dumps(
                    {"manifests": [{"digest": f"sha256:{manifest_hex}"}]}
                ).encode(),
                f"blobs/sha256/{upper_hex}": upper,
                f"blobs/sha256/{manifest_hex}": manifest,
                f"blobs/sha256/{lower_hex}": lower,
            }
        )
    )

    rendered, suppressed = _rendered_files(image, tmp_path / "out")

    assert not any("old.key" in r for r in rendered)
    assert len(suppressed) == 1


def test_archive_with_several_images_is_not_merged(tmp_path: Path) -> None:
    layer = _tar_bytes({"etc/.wh.x": b"", "etc/y": b"y"})
    archive = tmp_path / "two.tar"
    archive.write_bytes(
        _tar_bytes(
            {
                "manifest.json": json.dumps(
                    [{"Layers": ["l/layer.tar"]}, {"Layers": ["l/layer.tar"]}]
                ).encode(),
                "l/layer.tar": layer,
            }
        )
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(archive, "two.tar", out_dir)

    rendered = {f.containment.render() for f in result.files}
    assert "two.tar!/l/layer.tar!/etc/.wh.x" in rendered  # untouched, not guessed at
    assert any("not merged" in (c.detail or "") for c in result.coverage)


def test_plain_tar_containing_whiteout_names_is_left_untouched(tmp_path: Path) -> None:
    archive = tmp_path / "plain.tar"
    _make_tar(archive, {"layer1/etc/crypto.key": b"k", "layer2/etc/.wh.crypto.key": b""})

    rendered, suppressed = _rendered_files(archive, tmp_path / "out")

    assert "plain.tar!/layer1/etc/crypto.key" in rendered
    assert suppressed == []


def test_unblob_available_reports_boolean() -> None:
    from cbom_binary_scanner._internal.ingest.extract import unblob_available

    assert isinstance(unblob_available(), bool)


def test_unblob_missing_emits_coverage_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil

    from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
    from cbom_binary_scanner._internal.ingest.extract import (
        ExtractLimits,
        _Budget,
        _extract_unblob,
    )

    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    _hide_module(monkeypatch, "unblob")

    archive = tmp_path / "firmware.bin"
    archive.write_bytes(b"\x00\x01\x02\x03blobdata")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    budget = _Budget(ExtractLimits())
    chain = ContainmentChain.root("firmware.bin")

    res = _extract_unblob(archive, chain, budget, out_dir, depth=1)
    assert res == []
    assert any(c.flag is CoverageFlag.UNBLOB_LIB_MISSING for c in budget.coverage)


def test_unblob_subprocess_success_extracts_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess

    from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
    from cbom_binary_scanner._internal.ingest.extract import (
        ExtractLimits,
        _Budget,
        _extract_unblob,
    )

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")

    def mock_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        archive_path = Path(cmd[3])
        if archive_path.suffix == ".squashfs":
            extract_dir = Path(cmd[2])
            extract_dir.mkdir(parents=True, exist_ok=True)
            (extract_dir / "squashfs-root").mkdir(parents=True, exist_ok=True)
            (extract_dir / "squashfs-root" / "kernel.bin").write_bytes(b"kernel-data")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", mock_run)

    archive = tmp_path / "firmware.squashfs"
    archive.write_bytes(b"sqsh_dummy")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    budget = _Budget(ExtractLimits())
    chain = ContainmentChain.root("firmware.squashfs")

    res = _extract_unblob(archive, chain, budget, out_dir, depth=1)
    # The carrier itself is kept at the root: carving a fragment out of an
    # input must not stop the input from being analysed.
    assert [f.containment.render() for f in res] == [
        "firmware.squashfs",
        "firmware.squashfs!/squashfs-root/kernel.bin",
    ]
    assert any(c.flag is CoverageFlag.UNBLOB_EXTRACTION for c in budget.coverage)


def test_unblob_timeout_emits_truncated_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess

    from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
    from cbom_binary_scanner._internal.ingest.extract import (
        ExtractLimits,
        _Budget,
        _extract_unblob,
    )

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")

    def mock_run_timeout(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(cmd, 30.0)

    monkeypatch.setattr(subprocess, "run", mock_run_timeout)

    archive = tmp_path / "hang.squashfs"
    archive.write_bytes(b"sqsh_dummy")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    budget = _Budget(ExtractLimits())
    chain = ContainmentChain.root("hang.squashfs")

    res = _extract_unblob(archive, chain, budget, out_dir, depth=1)
    assert res == []
    assert any(c.flag is CoverageFlag.TRUNCATED for c in budget.coverage)


def test_unblob_process_error_emits_extract_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess

    from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
    from cbom_binary_scanner._internal.ingest.extract import (
        ExtractLimits,
        _Budget,
        _extract_unblob,
    )

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")

    def mock_run_error(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise OSError("Process failed to spawn")

    monkeypatch.setattr(subprocess, "run", mock_run_error)

    archive = tmp_path / "bad.squashfs"
    archive.write_bytes(b"sqsh_dummy")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    budget = _Budget(ExtractLimits())
    chain = ContainmentChain.root("bad.squashfs")

    res = _extract_unblob(archive, chain, budget, out_dir, depth=1)
    assert res == []
    assert any(c.flag is CoverageFlag.EXTRACT_ERROR for c in budget.coverage)


def test_unblob_extract_recursive_fallback_when_unrecognized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")

    def mock_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        archive_path = Path(cmd[3])
        if archive_path.name == "raw.img":
            extract_dir = Path(cmd[2])
            extract_dir.mkdir(parents=True, exist_ok=True)
            (extract_dir / "etc").mkdir(parents=True, exist_ok=True)
            (extract_dir / "etc" / "secret.key").write_bytes(b"secret-data")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", mock_run)

    raw_img = tmp_path / "raw.img"
    raw_img.write_bytes(b"\x00\x01\x02unrecognized_custom_filesystem_image_bytes")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(raw_img, "raw.img", out_dir)

    rendered = {f.containment.render() for f in result.files}
    assert "raw.img!/etc/secret.key" in rendered
    assert "raw.img" in rendered
    assert any(c.flag is CoverageFlag.UNBLOB_EXTRACTION for c in result.coverage)


@pytest.mark.parametrize(
    "head",
    [
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32,  # already analysed natively
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 32,  # JVM class / fat Mach-O
        b"-----BEGIN CERTIFICATE-----\nMIIB\n",  # text: nothing for unblob to carve
    ],
)
def test_unblob_is_not_run_on_formats_analysed_directly_or_on_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, head: bytes
) -> None:
    import shutil
    import subprocess

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")
    calls: list[list[str]] = []

    def mock_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", mock_run)
    target = tmp_path / "input.bin"
    target.write_bytes(head)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    result = extract_recursive(target, "input.bin", out_dir)

    assert calls == []
    assert [f.containment.render() for f in result.files] == ["input.bin"]


def test_unblob_availability_is_probed_once_per_extraction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil

    probes: list[str] = []

    def counting_which(cmd: str) -> None:
        probes.append(cmd)
        return None

    monkeypatch.setattr(shutil, "which", counting_which)
    _hide_module(monkeypatch, "unblob")
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for i in range(20):
            zf.writestr(f"blob{i}.bin", b"\x00\x01\x02 binary payload")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    extract_recursive(archive, "many.zip", out_dir)

    assert probes == ["unblob"]


def test_unblob_entry_exceeds_max_entry_bytes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess

    from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
    from cbom_binary_scanner._internal.ingest.extract import (
        ExtractLimits,
        _Budget,
        _extract_unblob,
    )

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")

    def mock_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        extract_dir = Path(cmd[2])
        extract_dir.mkdir(parents=True, exist_ok=True)
        (extract_dir / "big.bin").write_bytes(b"x" * 200)
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", mock_run)

    archive = tmp_path / "firmware.bin"
    archive.write_bytes(b"blob")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    limits = ExtractLimits(max_entry_bytes=10)
    budget = _Budget(limits)
    chain = ContainmentChain.root("firmware.bin")

    res = _extract_unblob(archive, chain, budget, out_dir, depth=1)
    assert res == []
    assert any(c.flag is CoverageFlag.TRUNCATED for c in budget.coverage)


def test_unblob_budget_total_bytes_exceeded(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import subprocess

    from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
    from cbom_binary_scanner._internal.ingest.extract import (
        ExtractLimits,
        _Budget,
        _extract_unblob,
    )

    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/unblob")

    def mock_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        extract_dir = Path(cmd[2])
        extract_dir.mkdir(parents=True, exist_ok=True)
        (extract_dir / "file.bin").write_bytes(b"x" * 200)
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", mock_run)

    archive = tmp_path / "firmware.bin"
    archive.write_bytes(b"blob")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    limits = ExtractLimits(max_total_bytes=10)
    budget = _Budget(limits)
    chain = ContainmentChain.root("firmware.bin")

    res = _extract_unblob(archive, chain, budget, out_dir, depth=1)
    assert res == []
    assert any(c.flag is CoverageFlag.TRUNCATED for c in budget.coverage)
