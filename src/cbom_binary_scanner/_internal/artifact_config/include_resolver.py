"""Resolving `include` directives for the server-configuration parsers, without leaving the
scan.

A server configuration is rarely one file: `nginx.conf` includes `conf.d/*.conf` and
`mime.types`, Apache's `httpd.conf` includes `extra/httpd-ssl.conf` and `conf.d/*.conf`, and
the TLS settings are as likely to be in the included file as in the including one. Reading
them is necessary; reading *anything the file names* is not safe. An `include
/etc/shadow;` or `include ../../../../home/x/.ssh/config;` in an extracted container layer
must not make the scanner read a file outside what it was asked to scan.

So every include is resolved against a scan root, and only files that lie inside it are
read:

- An absolute path is taken relative to the root, as if the root were `/` (a scanned image's
  `/etc/nginx/conf.d/*.conf` is `<root>/etc/nginx/conf.d/*.conf`).
- A relative path is taken relative to the including file's directory.
- The result is resolved (symlinks followed) and must still be inside the resolved root; a
  symlink that leads out is refused, and so is a `..` that climbs out.
- Globs are expanded within one directory level, in sorted order.
- Bounded: a depth limit, a file-count limit, a per-file size limit and a total-bytes limit,
  and a cycle (`a` includes `b` includes `a`) is cut at the second visit. When a limit or a
  refusal stops an include, `IncludeContext.problems` says so, and the parser turns that into
  a coverage flag rather than silence.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from pathlib import Path

MAX_DEPTH = 8
MAX_FILES = 128
MAX_FILE_BYTES = 1 << 20
MAX_TOTAL_BYTES = 8 << 20


@dataclass
class _State:
    """Counters and the active-file set, shared by a scan's contexts so the limits are per
    scan, not per file."""

    problems: list[str] = field(default_factory=list)
    files_read: int = 0
    bytes_read: int = 0
    active: set[Path] = field(default_factory=set)


@dataclass(frozen=True)
class IncludeContext:
    """The scan root and the including file's directory, plus what has been read so far."""

    root: Path
    base: Path
    state: _State = field(default_factory=_State)

    @property
    def problems(self) -> list[str]:
        return self.state.problems

    def _note(self, message: str) -> None:
        if message not in self.state.problems:
            self.state.problems.append(message)

    def child(self, directory: Path) -> IncludeContext:
        """The context for a file read through this one: same root and counters, new base."""
        return IncludeContext(self.root, directory, self.state)

    def expand(self, pattern: str, *, optional: bool = False) -> list[tuple[Path, bytes]]:
        """The (path, content) of every readable file the include pattern names, inside the root.

        `optional` is for data files a setting points at (a `dhparam` file), as opposed to an
        `include` whose absence is a hole in the inventory: a missing optional file is simply
        not read, and not reported as unresolved."""
        if not pattern or "\x00" in pattern or len(pattern) > 1024:
            self._note(f"include pattern refused: {pattern[:80]!r}")
            return []
        try:
            root = self.root.resolve()
        except OSError:
            self._note("scan root cannot be resolved")
            return []
        anchor = root if pattern.startswith("/") else self.base
        relative = pattern.lstrip("/") if pattern.startswith("/") else pattern
        candidate = os.path.normpath(os.path.join(str(anchor), relative))
        try:
            matches = sorted(glob.glob(candidate))
        except (OSError, ValueError):
            self._note(f"include pattern could not be expanded: {pattern[:80]!r}")
            return []
        if not matches and not glob.has_magic(candidate) and not optional:
            self._note(f"include target not in the scan: {pattern[:80]!r}")
        found: list[tuple[Path, bytes]] = []
        for match in matches:
            try:
                resolved = Path(match).resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if not resolved.is_relative_to(root):
                self._note(f"include outside the scan root refused: {pattern[:80]!r}")
                continue
            if not resolved.is_file():
                continue
            data = self._read(resolved)
            if data is not None:
                found.append((resolved, data))
        return found

    def _read(self, path: Path) -> bytes | None:
        state = self.state
        if state.files_read >= MAX_FILES:
            self._note(f"include limit reached ({MAX_FILES} files)")
            return None
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES or state.bytes_read + size > MAX_TOTAL_BYTES:
                self._note(f"include too large, not read: {path.name}")
                return None
            data = path.read_bytes()
        except OSError:
            return None
        state.files_read += 1
        state.bytes_read += len(data)
        return data

    def enter(self, path: Path) -> bool:
        """Mark `path` as being parsed. `False` when it already is (a cycle)."""
        if path in self.state.active:
            self._note(f"include cycle cut at {path.name}")
            return False
        self.state.active.add(path)
        return True

    def leave(self, path: Path) -> None:
        self.state.active.discard(path)


def context_for(local_path: Path, containment_last: str) -> IncludeContext | None:
    """The include context for a file extracted at `local_path`, whose path inside its
    immediately containing archive or directory is `containment_last`.

    The root is `local_path` with that member path peeled off: for an image layer extracted to
    `<tmp>/layer/`, a member `etc/nginx/nginx.conf` has root `<tmp>/layer`. A file with no
    directory part (a lone config scanned by itself) has its own directory as the root, so
    only siblings can be included."""
    parts = [p for p in containment_last.replace("\\", "/").split("/") if p and p != "."]
    if not parts:
        return None
    try:
        resolved = local_path.resolve()
    except OSError:
        return None
    root = resolved
    for _ in parts:
        root = root.parent
    if not resolved.is_relative_to(root):
        return None
    if len(parts) == 1:
        root = resolved.parent
    return IncludeContext(root=root, base=resolved.parent)
