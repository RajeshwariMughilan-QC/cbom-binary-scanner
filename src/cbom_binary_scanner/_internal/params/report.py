"""One binary's call-site parameters, as the scan reports them (`ScanResult.parameters`).

Built from a Ghidra run (`ghidra_runner.py`) and the rules (`apply.py`): every parameter with
how it was established, every crypto call no rule interprets, and the run's own outcome --
so a binary with no parameters says whether that is because there were none or because
the run did not happen.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.params.apply import (
    ParamFinding,
    UnclassifiedCall,
    apply_rules,
    unclassified_calls,
)
from cbom_binary_scanner._internal.params.c_api import is_c_crypto_api, normalise
from cbom_binary_scanner._internal.params.cpp_abi import cpp_arguments
from cbom_binary_scanner._internal.params.ghidra_runner import GhidraRun
from cbom_binary_scanner._internal.params.native_reach import native_reach
from cbom_binary_scanner._internal.params.reachability import Reach
from cbom_binary_scanner._internal.params.rules import load_rules


@dataclass(frozen=True)
class ParameterReport:
    file: str  # the file within the artifact (containment chain, joined)
    engine: str  # "ghidra"
    status: str  # GhidraRun.status
    detail: str
    seconds: float
    cached: bool
    go_release: str  # `go1.24`, from build info: selects Go's TLS defaults
    findings: tuple[ParamFinding, ...] = ()
    unclassified: tuple[UnclassifiedCall, ...] = ()
    language: str = "go"  # whose rules were applied: params/rules.py RULE_FILES
    # Whether each calling function is reached from the entry points (params/reachability.py,
    # dossier 0027): caller -> Reach. A caller not in it is `unknown` (not analysed).
    reach: Mapping[str, Reach] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "language": self.language,
            "engine": self.engine,
            "status": self.status,
            "detail": self.detail,
            "seconds": round(self.seconds, 1),
            "cached": self.cached,
            "go_release": self.go_release,
            "findings": [dataclasses.asdict(f) | {"exact": f.exact} for f in self.findings],
            "unclassified_calls": [dataclasses.asdict(u) for u in self.unclassified],
            "reach": {c: dataclasses.asdict(r) for c, r in sorted(self.reach.items())},
        }


def _c_names(fact: dict[str, object]) -> dict[str, object]:
    """A C fact with the callee and function-valued arguments in their C spelling (Mach-O's
    leading `_`, an ELF symbol version), so rules match whatever the binary format wrote. A C++
    call (`qname`, dossier 0031) is named by its qualified name, its words regrouped into the
    declared parameters."""
    out = cpp_arguments(dict(fact))
    if isinstance(out.get("callee"), str):
        out["callee"] = normalise(str(out["callee"]))
    args = out.get("args")
    if isinstance(args, list):
        out["args"] = [
            [{k: normalise(v) if k in ("fn", "sym") and isinstance(v, str) else v
              for k, v in value.items()} for value in arg]
            for arg in args
        ]  # fmt: skip
    return out


def go_release(toolchain: str | None) -> str:
    """`go1.24.7` -> `go1.24`; unknown -> empty (no default is then claimed)."""
    if not toolchain or not toolchain.startswith("go1."):
        return ""
    return ".".join(toolchain.split(".")[:2])


def build_report(
    file: str,
    run: GhidraRun,
    toolchain: str | None,
    language: str = "go",
    abi: frozenset[str] = frozenset(),
) -> ParameterReport:
    """`language` picks the rules: `go` (with `toolchain`, the binary's Go release) or `c`
    (with `abi`, the library release families its imports name: `c_api.CImports.abi`)."""
    release = go_release(toolchain) if language == "go" else ""
    if run.status != "ok":
        return ParameterReport(
            file, "ghidra", run.status, run.detail, run.seconds, run.cached, release,
            language=language,
        )  # fmt: skip
    report = _ghidra_report(file, run, release, language, abi)
    callers = {f.caller for f in report.findings}
    if run.graph is not None and callers:  # reached from the binary's roots? (dossier 0027)
        report = dataclasses.replace(report, reach=native_reach(run.graph, callers, language))
    return report


def _ghidra_report(
    file: str, run: GhidraRun, release: str, language: str, abi: frozenset[str] | set[str]
) -> ParameterReport:
    rules = load_rules(language)
    if language == "c":
        facts = tuple(_c_names(fact) | {"abi": sorted(abi)} for fact in run.facts)
        return ParameterReport(
            file,
            "ghidra",
            run.status,
            run.detail,
            run.seconds,
            run.cached,
            release,
            tuple(apply_rules(facts, rules)),
            tuple(unclassified_calls(facts, rules, is_c_crypto_api)),
            language,
        )
    return ParameterReport(
        file,
        "ghidra",
        run.status,
        run.detail,
        run.seconds,
        run.cached,
        release,
        tuple(apply_rules(run.facts, rules, release)),
        tuple(unclassified_calls(run.facts, rules)),
    )
