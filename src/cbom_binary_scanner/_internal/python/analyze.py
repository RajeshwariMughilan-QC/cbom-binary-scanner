"""One Python file in the pipeline: a `.pyc` or a script -> evidence, coverage, call sites.

`pipeline.py` calls `analyze_python_file` for every file the router sends to
`MANAGED_PYTHON` (dossier 0024). A bytecode file is read with our own reader
(`pyc.read_pyc`); a script is compiled, never run (`source.compile_source`). Anything that
cannot be read is a coverage flag naming the file, never a crash or a guess.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
)
from cbom_binary_scanner._internal.params.report import ParameterReport
from cbom_binary_scanner._internal.python.disasm import const_of, instructions, name_of
from cbom_binary_scanner._internal.python.errors import PythonFormatError, UnsupportedPythonVersion
from cbom_binary_scanner._internal.python.magic import classify
from cbom_binary_scanner._internal.python.marshal_reader import CodeObject
from cbom_binary_scanner._internal.python.pyc import read_pyc
from cbom_binary_scanner._internal.python.reach import PythonUnit
from cbom_binary_scanner._internal.python.resolver import analyze_code
from cbom_binary_scanner._internal.python.source import classify_source

_TAG = re.compile(r"\.(?:cpython|pypy)-?\d+[\w-]*$")


@dataclass
class PythonFileResult:
    evidence: list[EvidenceRecord] = field(default_factory=list)
    coverage: list[CoverageRecord] = field(default_factory=list)
    reports: list[ParameterReport] = field(default_factory=list)
    unit: PythonUnit | None = None  # for reachability across the bundle (python/reach.py)


def module_name(member: str) -> tuple[str, bool]:
    """A loose file's module name from its path: `pkg/__pycache__/mod.cpython-312.pyc` ->
    `mod`; `pkg/__init__.py` -> (`pkg`, package). A label for the call sites, nothing more."""
    parts = [p for p in re.split(r"[/\\]", member) if p and p != "__pycache__"]
    if not parts:
        return "", False
    stem = re.sub(r"\.(pyc|pyo|pyw|py)$", "", parts[-1])
    stem = _TAG.sub("", stem)
    if stem == "__init__":
        return (parts[-2] if len(parts) > 1 else ""), True
    return stem, False


def analyze_python_file(
    data: bytes,
    *,
    member: str,
    module: str,
    is_package: bool,
    bundled: bool,
    artifact_path: str,
    entry: bool = False,
    containment: tuple[str, ...],
    next_id: Callable[[], str],
) -> PythonFileResult:
    """`member`: the file's containment name; `module`: its dotted module name ("" for a loose
    file, then taken from `member`); `bundled`: it came out of a Python bundle."""
    result = PythonFileResult()
    unit = "!/".join(containment) or member
    if not module:
        module, is_package = module_name(member)
    code: CodeObject
    method = "python-bytecode"
    if classify(data[:4]) is not None:
        try:
            code = read_pyc(data).code
        except UnsupportedPythonVersion as exc:
            result.coverage.append(
                CoverageRecord(CoverageFlag.PYTHON_UNSUPPORTED_VERSION, detail=f"{unit}: {exc}")
            )
            return result
        except PythonFormatError as exc:
            result.coverage.append(
                CoverageRecord(CoverageFlag.PYTHON_PARSE_FAILED, detail=f"{unit}: {exc}")
            )
            return result
    else:
        verdict = classify_source(data, member.rsplit("/", 1)[-1])
        if verdict.code is None:
            detail = f"{unit}: {verdict.error or 'not Python source'}"
            result.coverage.append(CoverageRecord(CoverageFlag.PYTHON_PARSE_FAILED, detail=detail))
            return result
        code = verdict.code
        method = "python-source"
    try:
        analysed = analyze_code(
            code,
            module,
            unit=unit,
            artifact_path=artifact_path,
            containment=containment,
            next_id=next_id,
            is_package=is_package,
            bundled=bundled,
            method=method,
        )
    except PythonFormatError as exc:
        result.coverage.append(
            CoverageRecord(CoverageFlag.PYTHON_PARSE_FAILED, detail=f"{unit}: {exc}")
        )
        return result
    result.evidence.extend(analysed.evidence)
    result.reports.extend(analysed.reports)
    result.unit = PythonUnit(
        module=module,
        nodes=analysed.graph,
        entry=entry,
        loose=not bundled,
        main_guard=_has_main_guard(code),
        skipped_imports=_absolute_imports(code) if analysed.skipped else frozenset(),
    )
    return result


def _has_main_guard(code: CodeObject) -> bool:
    """`if __name__ == "__main__":` in the module's own code: it is run as a script."""
    return "__main__" in code.consts and "__name__" in code.names


def _absolute_imports(code: CodeObject) -> frozenset[str]:
    """Modules a skipped module imports absolutely (level 0: the constant loaded two
    instructions before `IMPORT_NAME`), in all its code. Relative imports stay inside its own
    package and are not counted."""
    out: set[str] = set()
    stack = [code]
    while stack:
        current = stack.pop()
        stack.extend(c for c in current.consts if isinstance(c, CodeObject))
        try:
            insns = instructions(current)
        except PythonFormatError:
            continue
        for i, insn in enumerate(insns):
            if insn.name != "IMPORT_NAME" or i < 2:
                continue
            level = insns[i - 2]
            absolute = (level.name == "LOAD_CONST" and const_of(current, level) == 0) or (
                level.name == "LOAD_SMALL_INT" and level.arg == 0
            )
            if absolute:
                out.add(name_of(current, insn))
    return frozenset(out)
