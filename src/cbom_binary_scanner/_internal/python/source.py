"""`.py` scripts: recognised by content, compiled (never run) to a code object (dossier 0024).

Decision 4 (2026-11-09): a script is a text file with a `#!...python` shebang, or one the
scanner's interpreter compiles; the `.py` / `.pyw` extension is only a hint (it lets a file
that does not compile be reported as a parse failure rather than as unrecognised).

`compile()` parses and generates bytecode; nothing is executed. Its input is bounded (size,
nesting via the interpreter's own recursion guard, caught), and the resulting code object goes
through the same marshal reader and fact walker as a `.pyc` -- one walker for both. Source the
host cannot parse (Python 2 syntax, a newer grammar) is a coverage flag, never a guess.
"""

from __future__ import annotations

import marshal
import re
import sys
import warnings
from dataclasses import dataclass

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.marshal_reader import CodeObject, load_code

MAX_SOURCE_BYTES = 4 * 1024 * 1024
_SHEBANG = re.compile(rb"^#![^\n]*\bpython[0-9.]*\b")
_HINT_SUFFIXES = (".py", ".pyw")
# Bytes that never occur in Python source text (C0 controls other than tab, LF, FF, CR).
_BINARY = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")


@dataclass(frozen=True)
class SourceVerdict:
    is_python: bool
    code: CodeObject | None = None
    error: str = ""  # a script by shebang or extension that did not compile


def _text(data: bytes) -> str | None:
    if len(data) > MAX_SOURCE_BYTES or not data.strip() or _BINARY.search(data[:65536]):
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def has_shebang(data: bytes) -> bool:
    return _SHEBANG.match(data[:256]) is not None


def compile_source(data: bytes, filename: str) -> CodeObject:
    """The module's code object, through our own marshal reader (one walker for source and
    bytecode). Raises `PythonFormatError` when the host cannot compile it."""
    text = _text(data)
    if text is None:
        raise PythonFormatError("not Python source text")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # SyntaxWarning for odd escapes is not our business
            code = compile(text, filename, "exec", dont_inherit=True, optimize=0)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError) as exc:
        raise PythonFormatError(f"does not compile: {type(exc).__name__}: {exc}") from exc
    version = (sys.version_info[0], sys.version_info[1])
    return load_code(marshal.dumps(code), version)


def classify_source(data: bytes, name: str) -> SourceVerdict:
    """Whether `data` is a Python script (see the module docstring), with its code object."""
    text = _text(data)
    if text is None:
        return SourceVerdict(False)
    signalled = has_shebang(data) or name.lower().endswith(_HINT_SUFFIXES)
    try:
        code = compile_source(data, name)
    except PythonFormatError as exc:
        return SourceVerdict(True, error=str(exc)) if signalled else SourceVerdict(False)
    if not signalled and not _looks_like_code(code):
        return SourceVerdict(False)
    return SourceVerdict(True, code=code)


def _looks_like_code(code: CodeObject) -> bool:
    """A text that merely happens to compile (`hello`, `a = 1` in a config file) is not taken
    for a script unless it imports something or defines a function or class: what any program
    worth scanning does. A compiled module is still a module; this only routes."""
    names = set(code.names)
    return bool(
        names & {"__import__"}
        or any(isinstance(c, CodeObject) for c in code.consts)
        or _imports(code)
    )


def _imports(code: CodeObject) -> bool:
    from cbom_binary_scanner._internal.python.disasm import instructions

    return any(i.name == "IMPORT_NAME" for i in instructions(code))
