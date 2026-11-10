"""The one error the Python readers raise on bad input (dossier 0024).

Every reader here takes hostile bytes; anything malformed, truncated, too large or too deep
becomes a `PythonFormatError` with a message saying where -- never an `IndexError`,
`struct.error`, `zlib.error`, `RecursionError` or `MemoryError` from deep inside.
"""

from __future__ import annotations


class PythonFormatError(ValueError):
    """Malformed, truncated or over-limit Python artifact data."""


class UnsupportedPythonVersion(PythonFormatError):
    """A recognised magic number whose bytecode this reader does not decode (Python 2.x, or a
    3.x line newer than the decoded range)."""

    def __init__(self, message: str, version: tuple[int, int] | None) -> None:
        super().__init__(message)
        self.version = version
