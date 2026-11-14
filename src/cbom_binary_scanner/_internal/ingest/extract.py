"""Bounded recursive archive extraction.

Formats:
- zip family: jar, war, ear, aar, zip, apk, appx, msix, nupkg;
- tar, tar.gz, tgz, `.zst`;
- `.deb` (`ar`);
- `.rpm` (optional `rpmfile`, else `RPM_LIB_MISSING`);
- ISO 9660 (optional `pycdlib`, else `ISO_LIB_MISSING`);
- container images (`docker save`, OCI): layers applied in order with
  whiteouts; hidden content is counted in `LAYER_CONTENT_SUPPRESSED`.

Safety:
- Every limit is explicit; hitting one sets `CoverageFlag.TRUNCATED`.
- Sizes are checked before decompression; zstd is read in bounded chunks.
- Member names never become filesystem paths (`_write_member`), so zip-slip is impossible.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import io
import json
import lzma
import mmap
import re
import shutil
import subprocess
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord
from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
from cbom_binary_scanner._internal.ingest.deno_compile import read_deno_compile
from cbom_binary_scanner._internal.ingest.dotnet_bundle import (
    BundleEntry,
    entry_bytes,
    read_bundle,
)
from cbom_binary_scanner._internal.ingest.python_bundle import bundle_parts, iter_parts
from cbom_binary_scanner._internal.ingest.script_bundles import (
    BundleParts,
    looks_like_asar,
    looks_like_phar,
    read_asar,
    read_bun_graph,
    read_node_sea,
    read_phar,
    read_pkg,
)

_ZIP_MAGIC = b"PK\x03\x04"
_ZIP_EMPTY_MAGIC = b"PK\x05\x06"  # an empty zip archive's local-file-header-less magic
_AR_MAGIC = b"!<arch>\n"
_AR_HEADER_SIZE = 60  # name(16) mtime(12) uid(6) gid(6) mode(8) size(10) end(2)
_AR_NAME_FIELD = slice(0, 16)
_AR_SIZE_FIELD = slice(48, 58)
_DEBIAN_BINARY_MEMBER = "debian-binary"  # a real .deb's first ar member, always
_RPM_MAGIC = b"\xed\xab\xee\xdb"  # RPM lead magic
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_ISO_MAGIC = b"CD001"
_ISO_MAGIC_OFFSET = 32769  # Primary Volume Descriptor, sector 16 * 2048-byte sectors + 1
_ISO_MIN_READ_SIZE = _ISO_MAGIC_OFFSET + len(_ISO_MAGIC)
# Thin Mach-O, both byte orders, 32- and 64-bit: what a .NET apphost for macOS is.
_MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
_NUSPEC_SUFFIX = ".nuspec"
_APPX_MANIFEST = "AppxManifest.xml"
_DOCKER_MANIFEST = "manifest.json"
_OCI_LAYOUT_MARKER = "oci-layout"
_UNBLOB_SNIFF_BYTES = 512  # enough to tell text from binary; every magic check needs <= 8


@dataclass(frozen=True)
class ExtractLimits:
    """Explicit extraction bounds. Defaults are informed by QDrishti's (ADR 0002)."""

    max_total_bytes: int = 2 * 1024**3  # 2 GiB
    max_entry_bytes: int = 128 * 1024**2  # 128 MiB
    max_depth: int = 6
    max_files: int = 40_000


@dataclass(frozen=True)
class ExtractedFile:
    containment: ContainmentChain
    local_path: Path
    size_bytes: int
    # Python bundles (dossier 0024): "pyinstaller" / "nuitka" on the executable and every part
    # of it; `module` is a bundled .pyc's dotted module name.
    runtime: str = ""
    module: str = ""
    entry: bool = False  # a bundle's script entry (reachability roots, dossier 0027)


@dataclass(frozen=True)
class ExtractionResult:
    files: tuple[ExtractedFile, ...]
    coverage: tuple[CoverageRecord, ...]


@dataclass
class _Budget:
    """Mutable counters for one `extract_recursive` call, passed through the recursion."""

    limits: ExtractLimits
    total_bytes: int = 0
    file_count: int = 0
    next_id: int = 0
    coverage: list[CoverageRecord] = field(default_factory=list)
    unblob_probe: bool | None = None  # probed once per extraction, not once per file

    def unblob_enabled(self) -> bool:
        # `shutil.which` walks all of PATH; probing it for every leaf file
        # doubled the scan time of a 2,926-class jar.
        if self.unblob_probe is None:
            self.unblob_probe = unblob_available()
        return self.unblob_probe

    def allocate_name(self, out_dir: Path) -> Path:
        self.next_id += 1
        return out_dir / f"{self.next_id:08d}.bin"

    def charge(self, size: int) -> bool:
        """Reserve budget for one entry. Returns False and flags TRUNCATED if over a limit."""
        if self.file_count + 1 > self.limits.max_files:
            self.coverage.append(
                CoverageRecord(CoverageFlag.TRUNCATED, detail="max_files limit reached")
            )
            return False
        if self.total_bytes + size > self.limits.max_total_bytes:
            self.coverage.append(
                CoverageRecord(CoverageFlag.TRUNCATED, detail="max_total_bytes limit reached")
            )
            return False
        self.total_bytes += size
        self.file_count += 1
        return True


def _looks_like_zip(head: bytes) -> bool:
    return head.startswith(_ZIP_MAGIC) or head.startswith(_ZIP_EMPTY_MAGIC)


def _looks_like_ar(head: bytes) -> bool:
    return head.startswith(_AR_MAGIC)


def _looks_like_rpm(head: bytes) -> bool:
    return head.startswith(_RPM_MAGIC)


def _looks_like_zstd(head: bytes) -> bool:
    return head.startswith(_ZSTD_MAGIC)


def _looks_like_iso(path: Path) -> bool:
    # Unlike every other format here, ISO 9660's magic isn't at file offset
    # 0 — the Primary Volume Descriptor sits at a fixed offset (32769), so
    # this reads there specifically rather than assuming the convention
    # every other check in this module follows.
    with path.open("rb") as f:
        f.seek(_ISO_MAGIC_OFFSET)
        return f.read(len(_ISO_MAGIC)) == _ISO_MAGIC


def _ar_first_member_name(archive_path: Path) -> str | None:
    with archive_path.open("rb") as f:
        if f.read(len(_AR_MAGIC)) != _AR_MAGIC:
            return None
        header = f.read(_AR_HEADER_SIZE)
        if len(header) < _AR_HEADER_SIZE:
            return None
        return header[_AR_NAME_FIELD].decode("ascii", errors="replace").strip()


def _looks_like_deb(archive_path: Path) -> bool:
    return _ar_first_member_name(archive_path) == _DEBIAN_BINARY_MEMBER


def _write_member(
    data_stream: IO[bytes], budget: _Budget, out_dir: Path, declared_size: int
) -> Path:
    """Write a member's bytes to a counter-named file, never a name-derived path (no zip-slip)."""
    target = budget.allocate_name(out_dir)
    remaining = declared_size
    with target.open("wb") as out:
        while remaining > 0:
            chunk = data_stream.read(min(remaining, 1 << 20))
            if not chunk:
                break
            out.write(chunk)
            remaining -= len(chunk)
    return target


# What the stdlib raises for *bad input* past the point where an archive has
# opened cleanly — none of them is a `BadZipFile`/`TarError`: an encrypted zip
# member (`RuntimeError`), an unsupported compression method
# (`NotImplementedError`), a corrupt deflate/xz block, a truncated .gz/.xz
# (`EOFError`), a CRC mismatch on read (`BadZipFile`, raised per member).
_DECODE_ERRORS: tuple[type[BaseException], ...] = (
    RuntimeError,
    NotImplementedError,
    EOFError,
    zlib.error,
    lzma.LZMAError,
    zipfile.BadZipFile,
)


def _is_decode_error(exc: BaseException) -> bool:
    """True if `exc` means the archive content is unreadable (not a bug or environment error).

    `RecursionError` is a bug; an `OSError` with an errno is the environment;
    a bz2/gzip `OSError` with no errno is corrupt input."""
    if isinstance(exc, RecursionError):
        return False
    if isinstance(exc, OSError):
        return exc.errno is None
    return isinstance(exc, _DECODE_ERRORS)


def _tag_zip_contents(member_names: list[str], depth: int, budget: _Budget) -> None:
    if depth != 1:
        return  # package-type identification is a top-level-artifact classification
    if any(name.endswith(_NUSPEC_SUFFIX) for name in member_names):
        budget.coverage.append(CoverageRecord(CoverageFlag.NUGET_PACKAGE))
    if any(Path(name).name == _APPX_MANIFEST for name in member_names):
        budget.coverage.append(CoverageRecord(CoverageFlag.APP_PACKAGE))


def _tag_tar_contents(member_names: list[str], depth: int, budget: _Budget) -> None:
    if depth != 1:
        return
    basenames = {Path(name).name for name in member_names}
    if _DOCKER_MANIFEST in basenames or _OCI_LAYOUT_MARKER in basenames:
        budget.coverage.append(CoverageRecord(CoverageFlag.CONTAINER_IMAGE))
    else:
        budget.coverage.append(CoverageRecord(CoverageFlag.RELEASE_ARCHIVE))


def _extract_zip(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    results: list[ExtractedFile] = []
    member_names: list[str] = []
    try:
        with zipfile.ZipFile(archive_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                member_names.append(info.filename)
                if not budget.charge(info.file_size):
                    return results
                if info.file_size > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED,
                            detail=f"entry exceeds max_entry_bytes: {info.filename}",
                        )
                    )
                    continue
                member_chain = chain.descend(info.filename)
                try:
                    with zf.open(info) as stream:
                        written = _write_member(stream, budget, out_dir, info.file_size)
                except Exception as exc:
                    if not _is_decode_error(exc):
                        raise
                    # Zip members are independent: one unreadable member is a
                    # gap in *that* member, not a reason to drop its siblings.
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.EXTRACT_ERROR,
                            detail=f"unreadable zip member ({type(exc).__name__}): "
                            f"{member_chain.render()}",
                        )
                    )
                    continue
                results.extend(
                    _member_and_contents(
                        ExtractedFile(member_chain, written, info.file_size),
                        budget,
                        out_dir,
                        depth + 1,
                    )
                )
    except zipfile.BadZipFile:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad zip archive"))
        return results
    if results:
        _tag_zip_contents(member_names, depth, budget)
    return results


def _extract_tar(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    results: list[ExtractedFile] = []
    member_names: list[str] = []
    try:
        with tarfile.open(archive_path) as tf:
            for member in tf:
                if not (member.isfile()):
                    continue  # symlinks/hardlinks/devices skipped — classic tar attack vectors
                member_names.append(member.name)
                if not budget.charge(member.size):
                    return results
                if member.size > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED,
                            detail=f"entry exceeds max_entry_bytes: {member.name}",
                        )
                    )
                    continue
                member_chain = chain.descend(member.name)
                stream = tf.extractfile(member)
                if stream is None:
                    continue
                with stream:
                    written = _write_member(stream, budget, out_dir, member.size)
                results.extend(
                    _member_and_contents(
                        ExtractedFile(member_chain, written, member.size),
                        budget,
                        out_dir,
                        depth + 1,
                    )
                )
    except tarfile.TarError:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad tar archive"))
        return results
    except Exception as exc:
        if not _is_decode_error(exc):
            raise
        # A tar is one sequential stream: past a corrupt or truncated block
        # nothing further is readable, so what was extracted is kept and the
        # rest is reported as a gap rather than abandoning the whole scan.
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.EXTRACT_ERROR,
                detail=f"corrupt or truncated tar stream ({type(exc).__name__}): {chain.render()}",
            )
        )
        return results
    if results:
        _tag_tar_contents(member_names, depth, budget)
    return results


# --- Container image layer merging --------------------------------------
#
# A layer's whiteouts delete paths from the layers *below* it, so they can
# only be applied once every layer of an image is extracted and the layer
# order is known. That order comes from the image's own metadata — Docker's
# `manifest.json` "Layers" list, or the OCI index -> manifest -> "layers"
# chain — never from tar member order or directory names.
_WHITEOUT_PREFIX = ".wh."
_OPAQUE_WHITEOUT = ".wh..wh..opq"
_OCI_INDEX = "index.json"
_MAX_IMAGE_METADATA_BYTES = 4 * 1024**2  # real manifests/indexes are a few KiB
_BLOB_DIGEST_RE = re.compile(r"^([a-z0-9]+):([a-f0-9]+)$")
_SUPPRESSED_EXAMPLES_SHOWN = 5


def _layer_path(member: str) -> str:
    """Normalise a tar member name: forward slashes, no leading `./` or `/`."""
    path = member.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _read_json(path: Path) -> object:
    try:
        if path.stat().st_size > _MAX_IMAGE_METADATA_BYTES:
            return None
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


def _blob_member(digest: object) -> str | None:
    if not isinstance(digest, str):
        return None
    match = _BLOB_DIGEST_RE.match(digest)
    return None if match is None else f"blobs/{match.group(1)}/{match.group(2)}"


def _image_layer_order(
    members: dict[str, ExtractedFile], budget: _Budget, image: str
) -> list[str] | None:
    """Layer paths bottom-to-top, or `None` if this is not an image with a known layer order."""
    manifest = members.get(_DOCKER_MANIFEST)
    if manifest is not None:
        doc = _read_json(manifest.local_path)
        if not (isinstance(doc, list) and doc and all(isinstance(e, dict) for e in doc)):
            return None  # some other file that happens to be called manifest.json
        if len(doc) != 1:
            # Several images sharing layers: a path deleted in one may be
            # live in another, so there is no single filesystem to report.
            budget.coverage.append(
                CoverageRecord(
                    CoverageFlag.CONTAINER_IMAGE,
                    detail=f"{image}: {len(doc)} images in one archive; layers not merged",
                )
            )
            return None
        layers = doc[0].get("Layers")
        if isinstance(layers, list) and layers and all(isinstance(x, str) for x in layers):
            return [_layer_path(x) for x in layers]
        return None

    index = members.get(_OCI_INDEX)
    if index is None:
        return None
    index_doc = _read_json(index.local_path)
    manifests = index_doc.get("manifests") if isinstance(index_doc, dict) else None
    if not (isinstance(manifests, list) and len(manifests) == 1):
        return None  # multi-platform index or not an OCI index: no single filesystem
    entry = manifests[0]
    manifest_member = _blob_member(entry.get("digest") if isinstance(entry, dict) else None)
    manifest_file = members.get(manifest_member) if manifest_member else None
    if manifest_file is None:
        return None
    image_doc = _read_json(manifest_file.local_path)
    layer_entries = image_doc.get("layers") if isinstance(image_doc, dict) else None
    if not isinstance(layer_entries, list) or not layer_entries:
        return None
    order = [_blob_member(e.get("digest") if isinstance(e, dict) else None) for e in layer_entries]
    if any(member is None for member in order):
        return None
    return [member for member in order if member is not None]


def _merge_image_layers(
    files: list[ExtractedFile], prefix: tuple[str, ...], budget: _Budget
) -> list[ExtractedFile]:
    depth = len(prefix)

    def in_image(ef: ExtractedFile) -> bool:
        return ef.containment.parts[:depth] == prefix

    members = {
        _layer_path(ef.containment.parts[depth]): ef
        for ef in files
        if len(ef.containment.parts) == depth + 1 and in_image(ef)
    }
    image = ContainmentChain(prefix).render()
    order = _image_layer_order(members, budget, image)
    if order is None:
        return files
    rank = {member: i for i, member in enumerate(order)}

    # (index into files, layer rank, path in the image filesystem)
    placed: list[tuple[int, int, str]] = []
    whiteout_markers: set[int] = set()
    deleted: list[tuple[int, str]] = []  # (rank of the deleting layer, path)
    opaque: list[tuple[int, str]] = []  # (rank of the layer, directory)
    for i, ef in enumerate(files):
        parts = ef.containment.parts
        if len(parts) < depth + 2 or not in_image(ef):
            continue
        layer = rank.get(_layer_path(parts[depth]))
        if layer is None:
            continue
        fs_path = _layer_path(parts[depth + 1])
        parent, _, name = fs_path.rpartition("/")
        if name.startswith(_WHITEOUT_PREFIX):
            whiteout_markers.add(i)
            if len(parts) == depth + 2:
                if name == _OPAQUE_WHITEOUT:
                    opaque.append((layer, parent))
                else:
                    target = name[len(_WHITEOUT_PREFIX) :]
                    deleted.append((layer, f"{parent}/{target}" if parent else target))
            continue
        placed.append((i, layer, fs_path))

    if not placed:
        return files
    top_layer_of: dict[str, int] = {}
    for _, layer, fs_path in placed:
        top_layer_of[fs_path] = max(layer, top_layer_of.get(fs_path, layer))

    def is_under(path: str, directory: str) -> bool:
        return not directory or path.startswith(directory + "/")

    suppressed: set[int] = set()
    for i, layer, fs_path in placed:
        # Whiteouts only ever reach *lower* layers (OCI image spec, "Whiteouts").
        replaced = top_layer_of[fs_path] > layer
        removed = any(
            wl > layer and (fs_path == target or is_under(fs_path, target))
            for wl, target in deleted
        )
        hidden = any(ol > layer and is_under(fs_path, directory) for ol, directory in opaque)
        if replaced or removed or hidden:
            suppressed.add(i)

    if not suppressed and not whiteout_markers:
        return files
    shown = sorted(
        files[i].containment.render()
        for i in suppressed
        if len(files[i].containment.parts) == depth + 2
    )
    if suppressed:
        examples = ", ".join(shown[:_SUPPRESSED_EXAMPLES_SHOWN])
        hidden_count = len(shown) - _SUPPRESSED_EXAMPLES_SHOWN
        more = f" (+{hidden_count} more)" if hidden_count > 0 else ""
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.LAYER_CONTENT_SUPPRESSED,
                detail=f"{len(shown)} file(s) deleted or replaced by a higher layer: "
                f"{examples}{more}",
            )
        )
    dropped = suppressed | whiteout_markers
    return [ef for i, ef in enumerate(files) if i not in dropped]


def _apply_image_layers(files: list[ExtractedFile], budget: _Budget) -> list[ExtractedFile]:
    """Present each container image as its runtime filesystem.

    Archives with `.wh.*` files but no image metadata are left alone."""
    candidates = {
        ef.containment.parts[:-1]
        for ef in files
        if len(ef.containment.parts) >= 2
        and _layer_path(ef.containment.parts[-1]) in (_DOCKER_MANIFEST, _OCI_INDEX)
    }
    for prefix in sorted(candidates, key=len):
        files = _merge_image_layers(files, prefix, budget)
    return files


def _extract_ar(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    """Extract a `.deb`-shaped `ar` archive. Static libraries (`.a`) never reach here."""
    results: list[ExtractedFile] = []
    try:
        with archive_path.open("rb") as f:
            if f.read(len(_AR_MAGIC)) != _AR_MAGIC:
                return results
            while True:
                header = f.read(_AR_HEADER_SIZE)
                if len(header) < _AR_HEADER_SIZE:
                    break
                name = header[_AR_NAME_FIELD].decode("ascii", errors="replace").strip()
                size_text = header[_AR_SIZE_FIELD].decode("ascii", errors="replace").strip()
                try:
                    size = int(size_text)
                except ValueError:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.EXTRACT_ERROR, detail="malformed ar member size"
                        )
                    )
                    break
                if size < 0:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.EXTRACT_ERROR, detail="malformed ar member size"
                        )
                    )
                    break
                if not budget.charge(size):
                    return results
                if size > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED, detail=f"entry exceeds max_entry_bytes: {name}"
                        )
                    )
                    f.seek(size + (size % 2), 1)
                    continue
                member_chain = chain.descend(name)
                written = _write_member(f, budget, out_dir, size)
                if size % 2 == 1:
                    f.read(1)  # ar members are padded to an even byte boundary
                results.extend(
                    _member_and_contents(
                        ExtractedFile(member_chain, written, size), budget, out_dir, depth + 1
                    )
                )
    except OSError:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad ar archive"))
        return results
    if results:
        budget.coverage.append(CoverageRecord(CoverageFlag.DEB_PACKAGE))
    return results


def _extract_zstd_tar(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    """Extract a zstd tar, decompressing in bounded chunks so it cannot expand unchecked."""
    if importlib.util.find_spec("zstandard") is None:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.DEB_ZSTD_UNSUPPORTED, detail=chain.render())
        )
        return []
    import zstandard

    decompressed_path = out_dir / f"{budget.allocate_name(out_dir).name}.zstd-decompressed"
    dctx = zstandard.ZstdDecompressor()
    written_bytes = 0
    try:
        with (
            archive_path.open("rb") as src,
            dctx.stream_reader(src) as reader,
            decompressed_path.open("wb") as dst,
        ):
            while True:
                chunk = reader.read(1 << 20)
                if not chunk:
                    break
                written_bytes += len(chunk)
                if written_bytes > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED,
                            detail=f"zstd decompression exceeds max_entry_bytes: {chain.render()}",
                        )
                    )
                    return []
                dst.write(chunk)
    except zstandard.ZstdError:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad zstd stream"))
        return []
    return _extract_tar(decompressed_path, chain, budget, out_dir, depth)


def _extract_rpm(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    if importlib.util.find_spec("rpmfile") is None:
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.RPM_LIB_MISSING,
                detail="rpmfile not installed — install the 'archives' extra to extract .rpm",
            )
        )
        return []
    import rpmfile

    results: list[ExtractedFile] = []
    try:
        with rpmfile.open(str(archive_path)) as rpm:
            for member in rpm.getmembers():
                if not budget.charge(member.size):
                    return results
                if member.size > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED,
                            detail=f"entry exceeds max_entry_bytes: {member.name}",
                        )
                    )
                    continue
                stream = rpm.extractfile(member.name)
                if stream is None:
                    continue
                member_chain = chain.descend(member.name)
                written = _write_member(stream, budget, out_dir, member.size)
                results.extend(
                    _member_and_contents(
                        ExtractedFile(member_chain, written, member.size),
                        budget,
                        out_dir,
                        depth + 1,
                    )
                )
    except Exception:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad rpm archive"))
        return results
    if results:
        budget.coverage.append(CoverageRecord(CoverageFlag.RPM_PACKAGE))
    return results


def _extract_iso(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    if importlib.util.find_spec("pycdlib") is None:
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.ISO_LIB_MISSING,
                detail="pycdlib not installed — install the 'archives' extra to extract .iso",
            )
        )
        return []
    import pycdlib

    results: list[ExtractedFile] = []
    iso = pycdlib.PyCdlib()
    try:
        iso.open(str(archive_path))
    except Exception:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad iso image"))
        return results
    try:
        for dirpath, _dirnames, filenames in iso.walk(iso_path="/"):
            for filename in filenames:
                iso_path = f"{dirpath.rstrip('/')}/{filename}"
                record = iso.get_record(iso_path=iso_path)
                size = record.get_data_length()
                if not budget.charge(size):
                    return results
                if size > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED,
                            detail=f"entry exceeds max_entry_bytes: {iso_path}",
                        )
                    )
                    continue
                member_chain = chain.descend(iso_path.lstrip("/"))
                with iso.open_file_from_iso(iso_path=iso_path) as stream:
                    written = _write_member(stream, budget, out_dir, size)
                results.extend(
                    _member_and_contents(
                        ExtractedFile(member_chain, written, size), budget, out_dir, depth + 1
                    )
                )
    except Exception:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad iso image"))
        return results
    finally:
        iso.close()
    if results:
        budget.coverage.append(CoverageRecord(CoverageFlag.ISO_IMAGE))
    return results


def unblob_available() -> bool:
    return shutil.which("unblob") is not None or importlib.util.find_spec("unblob") is not None


# Formats the pipeline analyses directly (ELF, PE, Mach-O thin and fat, JVM
# class, DEX, static-library `ar`). Handing these to unblob only carves
# fragments out of a file that is already understood.
_DIRECTLY_ANALYSED_MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"dex\n",
    _AR_MAGIC,
)
_TEXT_CONTROL_BYTES_ALLOWED = frozenset(b"\t\n\r\f")


def _is_unblob_candidate(head: bytes) -> bool:
    """True for binary containers unblob handles (filesystems, firmware, compressed streams).

    Text and formats analysed directly are not candidates."""
    if not head or head.startswith(_DIRECTLY_ANALYSED_MAGICS):
        return False
    return any(b < 0x20 and b not in _TEXT_CONTROL_BYTES_ALLOWED for b in head)


def _extract_unblob(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    if not unblob_available():
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.UNBLOB_LIB_MISSING,
                detail="unblob binary not installed — install unblob for deep firmware extraction",
            )
        )
        return []

    results: list[ExtractedFile] = []
    unblob_out = out_dir / f"unblob_{budget.next_id}"
    budget.next_id += 1
    unblob_out.mkdir(parents=True, exist_ok=True)

    cmd = ["unblob", "--extract-dir", str(unblob_out), str(archive_path)]
    try:
        subprocess.run(  # noqa: S603
            cmd,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.TRUNCATED, detail="unblob extraction timed out after 30s")
        )
        return results
    except Exception:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="unblob process execution failed")
        )
        return results

    if not unblob_out.exists():
        return results

    try:
        for p in sorted(unblob_out.rglob("*")):
            if not p.is_file():
                continue
            size = p.stat().st_size
            if not budget.charge(size):
                return results
            if size > budget.limits.max_entry_bytes:
                budget.coverage.append(
                    CoverageRecord(
                        CoverageFlag.TRUNCATED,
                        detail=f"entry exceeds max_entry_bytes: {p.name}",
                    )
                )
                continue
            rel_path = p.relative_to(unblob_out).as_posix()
            member_chain = chain.descend(rel_path)
            with p.open("rb") as stream:
                written = _write_member(stream, budget, out_dir, size)
            # unblob already extracts recursively; running it again over its
            # own output would re-carve the same bytes.
            results.extend(
                _member_and_contents(
                    ExtractedFile(member_chain, written, size),
                    budget,
                    out_dir,
                    depth + 1,
                    allow_unblob=False,
                )
            )
    except Exception:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="error reading unblob output")
        )
        return results
    finally:
        shutil.rmtree(unblob_out, ignore_errors=True)  # copied into budget-named files above

    if results:
        budget.coverage.append(CoverageRecord(CoverageFlag.UNBLOB_EXTRACTION))
        if depth == 1:
            # Carving something out of the input does not make the input a
            # mere container: `extract_recursive` only analyses the root when
            # nothing was extracted, so without this a firmware image that
            # yielded one carved file would never be scanned itself.
            results.insert(0, ExtractedFile(chain, archive_path, archive_path.stat().st_size))
    return results


def _member_and_contents(
    member: ExtractedFile,
    budget: _Budget,
    out_dir: Path,
    depth: int,
    *,
    allow_unblob: bool = True,
) -> list[ExtractedFile]:
    """A member, then its contents.

    If the member is itself a program container (a .NET bundle), its program part
    stands for the member, so the whole file is not analysed twice."""
    contents = _maybe_recurse(
        member.local_path, member.containment, budget, out_dir, depth, allow_unblob=allow_unblob
    )
    if any(c.containment == member.containment for c in contents):
        return contents
    return [member, *contents]


# Compressed tar streams (gzip, bzip2, xz, lzma "alone").
_COMPRESSED_MAGICS = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x5d\x00\x00")


def _may_be_tar(head: bytes) -> bool:
    """Whether `tarfile.is_tarfile` is worth asking (it reopens the file once per compression).
    A tar header's first 512 bytes always hold NUL padding (the name field is NUL-filled; POSIX
    ustar / GNU / v7 alike), so a NUL-free head that is no compressed stream is not a tar: every
    source and text file of a phar, an asar or a package skips the check."""
    return b"\x00" in head[:512] or head.startswith(_COMPRESSED_MAGICS)


def _looks_like_executable(head: bytes) -> bool:
    return head[:2] == b"MZ" or head[:4] == b"\x7fELF" or head[:4] in _MACHO_MAGICS


def _extract_dotnet_bundle(
    path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    """The apphost bytes and every file listed in the bundle manifest (dossier 0017)."""
    results: list[ExtractedFile] = []
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
            manifest = read_bundle(image)
            if manifest is None:
                return results
            # The apphost (no entry) under the bundle's own chain, then each file.
            parts: list[tuple[ContainmentChain, int, BundleEntry | None]] = [
                (chain, manifest.apphost_size, None),
                *((chain.descend(e.path), e.size, e) for e in manifest.entries),
            ]
            unreadable = 0
            for part_chain, size, entry in parts:
                if not budget.charge(size):
                    return results
                if size > budget.limits.max_entry_bytes:
                    budget.coverage.append(
                        CoverageRecord(
                            CoverageFlag.TRUNCATED,
                            detail=f"entry exceeds max_entry_bytes: {part_chain.render()}",
                        )
                    )
                    continue
                content = (
                    image[: manifest.apphost_size] if entry is None else entry_bytes(image, entry)
                )
                if content is None:
                    unreadable += 1
                    continue
                written = _write_member(io.BytesIO(content), budget, out_dir, size)
                if entry is None:
                    results.append(ExtractedFile(chain, written, size))
                else:
                    results.extend(
                        _member_and_contents(
                            ExtractedFile(part_chain, written, size), budget, out_dir, depth + 1
                        )
                    )
    except (OSError, ValueError):  # ValueError: mmap of an empty file
        budget.coverage.append(
            CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad .NET single-file bundle")
        )
        return results
    if unreadable:
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.EXTRACT_ERROR,
                detail=f"{unreadable} bundled file(s) did not decompress to their declared size",
            )
        )
    compressed = sum(1 for e in manifest.entries if e.compressed_size)
    budget.coverage.append(
        CoverageRecord(
            CoverageFlag.DOTNET_SINGLE_FILE_BUNDLE,
            detail=(
                f"bundle {manifest.major_version}.{manifest.minor_version}, "
                f"{len(manifest.entries)} files ({compressed} compressed)"
            ),
        )
    )
    return results


_PYTHON_BUNDLE_MAX_BYTES = 1024**3  # an executable larger than this is not opened as a bundle


def _extract_python_bundle(
    path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    """The executable (marked) and every part of its PyInstaller / Nuitka bundle (dossier
    0024): module pycs, bundled native libraries and data files, each recursed into."""
    size = path.stat().st_size
    if size > _PYTHON_BUNDLE_MAX_BYTES:
        return []
    parts = bundle_parts(path.read_bytes())
    if parts is None:
        return []
    results = [ExtractedFile(chain, path, size, runtime=parts.kind)]
    for part, content in iter_parts(parts):
        part_chain = chain.descend(part.name)
        if not budget.charge(len(content)):
            break
        if len(content) > budget.limits.max_entry_bytes:
            budget.coverage.append(
                CoverageRecord(
                    CoverageFlag.TRUNCATED,
                    detail=f"entry exceeds max_entry_bytes: {part_chain.render()}",
                )
            )
            continue
        written = _write_member(io.BytesIO(content), budget, out_dir, len(content))
        member = ExtractedFile(
            part_chain, written, len(content), parts.kind, part.module, entry=part.entry
        )
        if part.module:
            results.append(member)
        else:
            results.extend(
                dataclasses.replace(f, runtime=parts.kind)
                for f in _member_and_contents(member, budget, out_dir, depth + 1)
            )
    budget.coverage.append(CoverageRecord(CoverageFlag.PYTHON_BUNDLE, detail=parts.detail))
    if parts.encrypted:
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.PYTHON_ENCRYPTED_ARCHIVE,
                detail=f"{chain.render()}: encrypted PYZ entries are not read",
            )
        )
    if parts.problems:
        shown = "; ".join(parts.problems[:5])
        more = f" (+{len(parts.problems) - 5} more)" if len(parts.problems) > 5 else ""
        budget.coverage.append(
            CoverageRecord(
                CoverageFlag.PYTHON_PARSE_FAILED, detail=f"{chain.render()}: {shown}{more}"
            )
        )
    return results


_SCRIPT_BUNDLE_MAX_BYTES = 1024**3


def _extract_script_bundle(
    path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
    reader: Callable[[bytes], BundleParts | None],
    *,
    keep_self: bool,
) -> list[ExtractedFile]:
    """The files of an Electron asar or a Node single-executable app (dossier 0034), each
    recursed into; `keep_self`: the container is also analysed (a SEA's runtime)."""
    if path.stat().st_size > _SCRIPT_BUNDLE_MAX_BYTES:
        return []
    data = path.read_bytes()
    parts = reader(data)
    if parts is None:
        return []
    results: list[ExtractedFile] = []
    if keep_self:
        runtime = path
        if parts.span is not None and budget.charge(len(data)):
            # The runtime without its bundled scripts (zeroed, same size and offsets), so the
            # native reader does not report script text as names the binary carries.
            lo, hi = parts.span
            blank = bytearray(data)
            blank[lo:hi] = bytes(hi - lo)
            runtime = _write_member(io.BytesIO(bytes(blank)), budget, out_dir, len(blank))
        results.append(ExtractedFile(chain, runtime, len(data)))
    for name, content in parts.files:
        part_chain = chain.descend(name)
        if not budget.charge(len(content)):
            break
        if len(content) > budget.limits.max_entry_bytes:
            budget.coverage.append(
                CoverageRecord(
                    CoverageFlag.TRUNCATED,
                    detail=f"entry exceeds max_entry_bytes: {part_chain.render()}",
                )
            )
            continue
        written = _write_member(io.BytesIO(content), budget, out_dir, len(content))
        results.extend(
            _member_and_contents(
                ExtractedFile(part_chain, written, len(content)), budget, out_dir, depth + 1
            )
        )
    if parts.detail:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.SCRIPT_BUNDLE, detail=f"{chain.render()}: {parts.detail}")
        )
    if parts.problems:
        shown = "; ".join(parts.problems[:5])
        more = f" (+{len(parts.problems) - 5} more)" if len(parts.problems) > 5 else ""
        budget.coverage.append(
            CoverageRecord(CoverageFlag.SCRIPT_NOT_READ, detail=f"{chain.render()}: {shown}{more}")
        )
    return results or ([ExtractedFile(chain, path, path.stat().st_size)] if keep_self else [])


def _maybe_recurse(
    path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
    *,
    allow_unblob: bool = True,
) -> list[ExtractedFile]:
    if depth > budget.limits.max_depth:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.TRUNCATED, detail=f"max_depth reached at {chain.render()}")
        )
        return []
    with path.open("rb") as f:
        head = f.read(_UNBLOB_SNIFF_BYTES)
    # Specific, reliable magic-byte checks first; `tarfile.is_tarfile`
    # last — it's the least reliable check here (verified against a real
    # ISO 9660 fixture: `tarfile.is_tarfile` returns a false positive on it,
    # since a ustar header check is lenient enough to occasionally match
    # unrelated binary structure). Checking ISO/rpm/ar/zstd first means a
    # real tar file is still correctly recognized (none of the more
    # specific checks match a real tar), while a false positive like this
    # one is preempted by a check that's actually specific to the format.
    if _looks_like_zip(head):
        return _extract_zip(path, chain, budget, out_dir, depth)
    if looks_like_asar(head):  # Electron app archive (dossier 0034)
        return _extract_script_bundle(
            path, chain, budget, out_dir, depth, read_asar, keep_self=False
        )
    if looks_like_phar(head):  # a PHP archive (dossier 0034): its files stand for it
        bundled = _extract_script_bundle(
            path, chain, budget, out_dir, depth, read_phar, keep_self=False
        )
        if bundled:
            return bundled
    if _looks_like_zstd(head):
        return _extract_zstd_tar(path, chain, budget, out_dir, depth)
    if _looks_like_ar(head) and _looks_like_deb(path):
        return _extract_ar(path, chain, budget, out_dir, depth)
    if _looks_like_rpm(head):
        return _extract_rpm(path, chain, budget, out_dir, depth)
    if path.stat().st_size >= _ISO_MIN_READ_SIZE and _looks_like_iso(path):
        return _extract_iso(path, chain, budget, out_dir, depth)
    if _looks_like_executable(head):
        # An executable is never a tar, and its payload, if any, is a bundle.
        bundled = _extract_dotnet_bundle(path, chain, budget, out_dir, depth)
        if bundled:
            return bundled
        bundled = _extract_python_bundle(path, chain, budget, out_dir, depth)
        if bundled:
            return bundled
        bundled = _extract_script_bundle(  # Node single-executable app (dossier 0034)
            path, chain, budget, out_dir, depth, read_node_sea, keep_self=True
        )
        if bundled:
            return bundled
        bundled = _extract_script_bundle(  # `bun build --compile` (dossier 0034)
            path, chain, budget, out_dir, depth, read_bun_graph, keep_self=True
        )
        if bundled:
            return bundled
        bundled = _extract_script_bundle(  # `deno compile` (dossier 0034)
            path, chain, budget, out_dir, depth, read_deno_compile, keep_self=True
        )
        if bundled:
            return bundled
        bundled = _extract_script_bundle(  # `pkg` (dossier 0034)
            path, chain, budget, out_dir, depth, read_pkg, keep_self=True
        )
        if bundled:
            return bundled
    elif _may_be_tar(head) and tarfile.is_tarfile(path):
        return _extract_tar(path, chain, budget, out_dir, depth)
    if allow_unblob and _is_unblob_candidate(head) and budget.unblob_enabled():
        return _extract_unblob(path, chain, budget, out_dir, depth)
    return []


def extract_recursive(
    root_path: Path,
    root_name: str,
    out_dir: Path,
    limits: ExtractLimits | None = None,
) -> ExtractionResult:
    """Extract `root_path` and all nested archives into `out_dir`, within limits.

    `out_dir` must exist; callers get it from the injected `TempDirFactory`.
    """
    budget = _Budget(limits or ExtractLimits())
    chain = ContainmentChain.root(root_name)
    files = _maybe_recurse(root_path, chain, budget, out_dir, depth=1)
    if files:
        files = _apply_image_layers(files, budget)
    else:
        # Not an archive at all (or an archive nothing survived extracting
        # from) — the root file itself is the one thing to analyse.
        size = root_path.stat().st_size
        files = [ExtractedFile(chain, root_path, size)]
    return ExtractionResult(files=tuple(files), coverage=tuple(budget.coverage))
