"""Injected side-effect ports.

The scanner never constructs a logger or writes to a fixed temp location
itself — both are supplied by the caller. This keeps the package free of
global state and import-time side effects (see the integration contract in
``docs/decisions/``), and lets a host application (e.g. QDrishti) route our
logs and temp files through its own infrastructure without any adapter code
beyond passing these two objects in.

Both protocols are deliberately narrow enough that stdlib types satisfy them
structurally with no wrapping: ``logging.getLogger(...)`` for `Logger`, and
the ``tempfile.TemporaryDirectory`` class itself (not an instance) for
`TempDirFactory`.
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
    """A zero-argument callable producing a context-managed scratch directory.

    ``tempfile.TemporaryDirectory`` (the class, called with no arguments)
    satisfies this directly: ``factory()`` yields a path string usable as a
    scratch directory for the duration of a single scan, and the caller
    controls cleanup semantics (e.g. ``delete=False`` for debugging) by
    supplying a different factory.
    """

    def __call__(self) -> AbstractContextManager[str]: ...  # pragma: no cover
