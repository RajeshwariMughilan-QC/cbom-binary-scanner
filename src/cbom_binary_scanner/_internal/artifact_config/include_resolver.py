"""Resolve `include` directives in server configs without reading outside the scan root.

TLS settings often live in included files, but an include such as `/etc/shadow`
or `../../.ssh/config` must not be followed out of the scanned tree. Rules:

- Absolute paths are relative to the scan root; relative paths to the including file.
- Paths are resolved (symlinks too) and must stay inside the root.
- Globs expand one directory level, sorted.
- Depth, file count, per-file size and total size are bounded; cycles are cut.
- Every refusal or limit hit is recorded in `IncludeContext.problems`
  and becomes a coverage flag.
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
    """Counters and active files shared across a scan, so limits apply per scan."""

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
        """`(path, content)` of each readable file matching the include pattern inside the root.

        With `optional=True` (e.g. a `dhparam` file) a missing file is not reported."""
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
    """Include context for a file extracted at `local_path`.

    The root is `local_path` minus `containment_last` (its path inside the archive).
    A lone file uses its own directory as root."""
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
