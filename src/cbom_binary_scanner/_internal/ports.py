"""Injected side-effect ports: logger and temp-directory factory.

The scanner creates neither, so it has no global state or import-time side
effects, and a host app can supply its own. Stdlib types fit directly:
`logging.getLogger(...)` and the `tempfile.TemporaryDirectory` class.
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from typing import Protocol, runtime_checkable


@runtime_checkable
class Logger(Protocol):
    """Structural subset of :class:`logging.Logger` we depend on."""

    def debug(self, msg: str, /, *args: object) -> None: ...  # pragma: no cover

    def info(self, msg: str, /, *args: object) -> None: ...  # pragma: no cover

    def warning(self, msg: str, /, *args: object) -> None: ...  # pragma: no cover

    def error(self, msg: str, /, *args: object) -> None: ...  # pragma: no cover


class TempDirFactory(Protocol):
    """Zero-argument callable returning a context-managed scratch directory.

    `tempfile.TemporaryDirectory` (the class) fits; pass another factory to change cleanup.
    """

    def __call__(self) -> AbstractContextManager[str]: ...  # pragma: no cover
