"""One script file in the pipeline -> evidence, coverage, call sites (dossier 0034).

`pipeline.py` calls `analyze_script_file` for every file the router sends to `SCRIPT`. The file
is parsed (tree-sitter), never run; facts go through the shared rules engine with the
language's rules, and the report's findings name the algorithms, as for Python
(`python/resolver.evidence_from`). A file the grammar cannot fully parse is still read where it
parsed, with a coverage flag giving the share in error regions.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord, EvidenceRecord
from cbom_binary_scanner._internal.params.bytecode_report import build_bytecode_report
from cbom_binary_scanner._internal.params.report import ParameterReport
from cbom_binary_scanner._internal.python.resolver import evidence_from
from cbom_binary_scanner._internal.scripts.detect import MAX_SCRIPT_BYTES
from cbom_binary_scanner._internal.scripts.reach import script_reach

# Share of a file in error regions above which the parse is reported as a gap.
ERROR_REPORT_RATIO = 0.0


@dataclass
class ScriptResult:
    evidence: list[EvidenceRecord] = field(default_factory=list)
    coverage: list[CoverageRecord] = field(default_factory=list)
    reports: list[ParameterReport] = field(default_factory=list)


def _is_api(language: str) -> Callable[[str], bool]:
    from cbom_binary_scanner._internal.params.rules import load_rules

    symbols = frozenset(s for r in load_rules(language).rules for s in r.symbols)
    return lambda symbol: symbol in symbols


def analyze_script_file(
    data: bytes,
    *,
    language: str,
    member: str,
    artifact_path: str,
    containment: tuple[str, ...],
    next_id: Callable[[], str],
) -> ScriptResult:
    result = ScriptResult()
    unit = "!/".join(containment) or member
    if len(data) > MAX_SCRIPT_BYTES:
        result.coverage.append(CoverageRecord(
            CoverageFlag.SCRIPT_NOT_READ, detail=f"{unit}: {len(data)} bytes, over the limit"
        ))  # fmt: skip
        return result
    if language == "javascript":
        from cbom_binary_scanner._internal.scripts.js_facts import js_facts

        parsed: Any = js_facts(data, member)
    elif language == "php":
        from cbom_binary_scanner._internal.scripts.php_facts import php_facts

        parsed = php_facts(data, member)
    elif language == "ruby":
        from cbom_binary_scanner._internal.scripts.ruby_facts import ruby_facts

        parsed = ruby_facts(data, member)
    else:
        result.coverage.append(CoverageRecord(
            CoverageFlag.SCRIPT_NOT_READ, detail=f"{unit}: {language} is not read yet"
        ))  # fmt: skip
        return result
    if parsed.error_ratio > ERROR_REPORT_RATIO:
        result.coverage.append(CoverageRecord(
            CoverageFlag.SCRIPT_PARSE_ERRORS,
            detail=f"{unit}: {parsed.error_ratio:.1%} of the file in parse-error regions",
        ))  # fmt: skip
    report = build_bytecode_report(unit, parsed.facts, _is_api(language), language)
    result.evidence = evidence_from(
        parsed.facts,
        report,
        artifact_path=artifact_path,
        containment=containment,
        next_id=next_id,
        method=f"{language}-source",
    )
    if report.findings or report.unclassified:
        # Within this file (scripts/reach.py): what its top-level code or other files can reach.
        callers = {f.caller for f in report.findings}
        result.reports.append(replace(report, reach=script_reach(parsed.graph, callers)))
    return result
