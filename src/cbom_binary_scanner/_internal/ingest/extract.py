"""Bounded recursive extraction for zip-family, tar-family, `ar` (`.deb`),
RPM, and ISO 9660 archives.

Covers jar/war/ear/aar/zip/apk/appx/msix/nupkg (all zip containers under the
hood), tar/tar.gz/tgz, `.deb` (a Unix `ar` archive holding
`control.tar.*`/`data.tar.*` members, `.zst`-compressed members included),
`.rpm` (via the optional `rpmfile` dependency), and ISO 9660 images (via the
optional `pycdlib` dependency). RPM/ISO degrade to a named `CoverageFlag`
(`RPM_LIB_MISSING`/`ISO_LIB_MISSING`) when their optional dependency isn't
installed — never a crash, the same pattern `native/unpack.py` uses for a
missing `upx` binary. OCI/Docker container-image *layer merging*
(whiteout-aware single-filesystem view) stays out of scope — see
docs/ingestion.md; the generic tar extractor already reaches into every
layer since it recurses into every member it writes, so a container image's
files are all still reached, just not presented as one merged view.

Every limit is a named constant, passed explicitly, never hidden inside the
function. Hitting one is a :class:`CoverageFlag.TRUNCATED` on the result,
never a silent stop and never an unbounded read — declared sizes are
checked *before* decompression, not after (including the zstd streaming
decompressor, which is read in bounded chunks specifically so a small
malicious `.zst` can't expand unboundedly in memory), and archive member
names are never used to construct filesystem paths (the classic zip-slip
vector is structurally unreachable here, not merely validated against,
since nothing ever builds a path from attacker-controlled member-name text
— see ``_write_member``).
"""

from __future__ import annotations

import importlib.util
import lzma
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord
from cbom_binary_scanner._internal.ingest.containment import ContainmentChain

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
_NUSPEC_SUFFIX = ".nuspec"
_APPX_MANIFEST = "AppxManifest.xml"
_DOCKER_MANIFEST = "manifest.json"
_OCI_LAYOUT_MARKER = "oci-layout"


@dataclass(frozen=True)
class ExtractLimits:
    """Named, explicit bounds — no parser in this module reads without one.
    Defaults are a sanity baseline informed by QDrishti's proven-in-production
    values (docs/decisions/0002-requirements-audit-of-qdrishti.md), not
    copied blindly — independently reasonable for a single scan's working set.
    """

    max_total_bytes: int = 2 * 1024**3  # 2 GiB
    max_entry_bytes: int = 128 * 1024**2  # 128 MiB
    max_depth: int = 6
    max_files: int = 40_000


@dataclass(frozen=True)
class ExtractedFile:
    containment: ContainmentChain
    local_path: Path
    size_bytes: int


@dataclass(frozen=True)
class ExtractionResult:
    files: tuple[ExtractedFile, ...]
    coverage: tuple[CoverageRecord, ...]


@dataclass
class _Budget:
    """Mutable extraction-wide counters, threaded through the recursion by
    reference — not global state (it's constructed fresh per top-level call
    to :func:`extract_recursive` and never escapes it)."""

    limits: ExtractLimits
    total_bytes: int = 0
    file_count: int = 0
    next_id: int = 0
    coverage: list[CoverageRecord] = field(default_factory=list)

    def allocate_name(self, out_dir: Path) -> Path:
        self.next_id += 1
        return out_dir / f"{self.next_id:08d}.bin"

    def charge(self, size: int) -> bool:
        """Returns False (and flags TRUNCATED) if this entry would blow the
        total-bytes or file-count budget — checked before any read happens."""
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
    """Writes an archive member's bytes to a budget-allocated, counter-named
    file — never to a path derived from the member's own name. This is what
    makes zip-slip structurally unreachable rather than merely guarded
    against: there is no code path in this module that turns untrusted
    archive-member-name text into a filesystem path component."""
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
    """Whether `exc` is an archive's content being unreadable, as opposed to a
    bug or an environment failure. `RecursionError` is a `RuntimeError` but a
    bug; an `OSError` carrying an errno (disk full, permission denied) is the
    environment. bz2/gzip report a corrupt stream as an `OSError` with no
    errno, and that one is input."""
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
                results.append(ExtractedFile(member_chain, written, info.file_size))
                results.extend(_maybe_recurse(written, member_chain, budget, out_dir, depth + 1))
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
                results.append(ExtractedFile(member_chain, written, member.size))
                results.extend(_maybe_recurse(written, member_chain, budget, out_dir, depth + 1))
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


def _extract_ar(
    archive_path: Path,
    chain: ContainmentChain,
    budget: _Budget,
    out_dir: Path,
    depth: int,
) -> list[ExtractedFile]:
    """Only ever called for an `ar` archive already confirmed `.deb`-shaped
    (`_looks_like_deb`) — a genuine static library (`.a`) never reaches
    here, so `router.py`'s existing `_AR_MAGIC` -> NATIVE routing for real
    static libraries is completely unaffected."""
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
                results.append(ExtractedFile(member_chain, written, size))
                results.extend(_maybe_recurse(written, member_chain, budget, out_dir, depth + 1))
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
    """A zstd-compressed tar (`.deb`'s `control.tar.zst`/`data.tar.zst`, or
    any standalone `.tar.zst` encountered during recursion) — decompressed
    in bounded chunks specifically so a small malicious `.zst` can't expand
    unboundedly before its declared/discovered size is ever checked (the
    same "validate before decompressing" principle every other extractor
    here follows via `budget.charge`)."""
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
                results.append(ExtractedFile(member_chain, written, member.size))
                results.extend(_maybe_recurse(written, member_chain, budget, out_dir, depth + 1))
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
                results.append(ExtractedFile(member_chain, written, size))
                results.extend(_maybe_recurse(written, member_chain, budget, out_dir, depth + 1))
    except Exception:
        budget.coverage.append(CoverageRecord(CoverageFlag.EXTRACT_ERROR, detail="bad iso image"))
        return results
    finally:
        iso.close()
    if results:
        budget.coverage.append(CoverageRecord(CoverageFlag.ISO_IMAGE))
    return results


def _maybe_recurse(
    path: Path, chain: ContainmentChain, budget: _Budget, out_dir: Path, depth: int
) -> list[ExtractedFile]:
    if depth > budget.limits.max_depth:
        budget.coverage.append(
            CoverageRecord(CoverageFlag.TRUNCATED, detail=f"max_depth reached at {chain.render()}")
        )
        return []
    with path.open("rb") as f:
        head = f.read(8)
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
    if _looks_like_zstd(head):
        return _extract_zstd_tar(path, chain, budget, out_dir, depth)
    if _looks_like_ar(head) and _looks_like_deb(path):
        return _extract_ar(path, chain, budget, out_dir, depth)
    if _looks_like_rpm(head):
        return _extract_rpm(path, chain, budget, out_dir, depth)
    if path.stat().st_size >= _ISO_MIN_READ_SIZE and _looks_like_iso(path):
        return _extract_iso(path, chain, budget, out_dir, depth)
    if tarfile.is_tarfile(path):
        return _extract_tar(path, chain, budget, out_dir, depth)
    return []


def extract_recursive(
    root_path: Path,
    root_name: str,
    out_dir: Path,
    limits: ExtractLimits | None = None,
) -> ExtractionResult:
    """Extracts ``root_path`` (and every nested zip/tar archive within it,
    depth- and size-bounded) into ``out_dir``. ``out_dir`` must already
    exist and be writable — callers get it from the injected
    ``TempDirFactory`` (see ``_internal/ports.py``), never from a fixed path
    this module picks itself.
    """
    budget = _Budget(limits or ExtractLimits())
    chain = ContainmentChain.root(root_name)
    files = _maybe_recurse(root_path, chain, budget, out_dir, depth=1)
    if not files:
        # Not an archive at all (or an archive nothing survived extracting
        # from) — the root file itself is the one thing to analyse.
        size = root_path.stat().st_size
        files = [ExtractedFile(chain, root_path, size)]
    return ExtractionResult(files=tuple(files), coverage=tuple(budget.coverage))
