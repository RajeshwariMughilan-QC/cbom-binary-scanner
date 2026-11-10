"""Python code -> call-site parameters and algorithm evidence (dossier 0024).

One module's code object goes through `facts.py` (the stack simulation) and the shared rules
engine (`params/bytecode_report.py`, language `python`); the report's findings then name the
algorithms, so a component exists for every crypto call whether or not a parameter was read --
as the JVM / .NET resolvers make evidence beside their call sites.

- **Provider-internal modules** (`cryptography.*`, `Crypto.*`, `nacl.*`, `OpenSSL.*` ...): a
  crypto library calling itself is implementation, not usage -- skipped, as
  `managed/resolver._is_provider_internal` does for BouncyCastle (dossier 0024, section 4).
- **The interpreter's standard library** inside a bundle (`hashlib`, `uuid`, `ssl` ...): the
  runtime, not the application -- skipped here; the runtime's native algorithms are marked
  runtime-provided by the pipeline (decision 5).
- **Bundled third-party packages** (`urllib3`, `botocore` ...): real usage, reported with their
  module (decision 5): the evidence's location names the module.
- **An object built for another call** (`Cipher(algorithms.AES(key), modes.ECB())`): the inner
  call's algorithm or mode is part of the outer call's finding, not a component of its own; a
  key size the inner call read moves with it.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    CryptoParameters,
    EvidenceRecord,
    EvidenceType,
    Location,
    ProvidedBy,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.params.apply import ParamFinding
from cbom_binary_scanner._internal.params.bytecode_report import build_bytecode_report
from cbom_binary_scanner._internal.params.python_api_generated import PYTHON_DECISIONS
from cbom_binary_scanner._internal.params.report import ParameterReport
from cbom_binary_scanner._internal.python.facts import CodeNode, Fact, code_facts
from cbom_binary_scanner._internal.python.marshal_reader import CodeObject

# Top-level packages of the crypto libraries the rules describe (and paramiko / jwcrypto):
# their own modules calling each other are the library's implementation.
PROVIDER_PACKAGES = frozenset(
    {
        "cryptography", "Crypto", "Cryptodome", "nacl", "OpenSSL", "jwt", "jose", "josepy",
        "authlib", "passlib", "ecdsa", "rsa", "bcrypt", "argon2", "tink", "oqs", "M2Crypto",
        "pysodium", "pgpy", "gnupg", "paramiko", "jwcrypto", "hashlib", "hmac", "ssl",
        "secrets", "_hashlib", "_ssl", "_blake2", "_sha2", "_sha3", "_md5", "_sha1",
    }
)  # fmt: skip
STDLIB_MODULES: frozenset[str] = frozenset(getattr(sys, "stdlib_module_names", ()))

_SPLIT = re.compile(r"^(AES|Camellia|ARIA)(?:-(128|192|256))?(?:-([A-Z0-9]+))?$")
_KEY_NAMED = frozenset({"Ed25519", "Ed448", "X25519", "X448"})
_ABSORBING = frozenset({"algorithm", "mode"})


def is_python_crypto_api(symbol: str) -> bool:
    return symbol in PYTHON_DECISIONS


def top_package(module: str) -> str:
    return module.split(".", 1)[0]


def is_provider_internal(module: str) -> bool:
    return top_package(module) in PROVIDER_PACKAGES


@dataclass
class PythonResult:
    evidence: list[EvidenceRecord] = field(default_factory=list)
    reports: list[ParameterReport] = field(default_factory=list)
    skipped: str = ""  # why the module was not analysed (provider-internal, stdlib)
    graph: dict[str, CodeNode] = field(default_factory=dict)  # for reachability (0027)


def _sites(fact: Fact) -> list[int]:
    value = fact.get("site", [])
    return [v for v in value if isinstance(v, int)] if isinstance(value, list) else []


def _argument_sites(fact: Fact) -> list[int]:
    values: list[object] = []
    args = fact.get("args", [])
    if isinstance(args, list):
        for arg in args:
            values.extend(arg if isinstance(arg, list) else [])
    kwargs = fact.get("kwargs", {})
    if isinstance(kwargs, dict):
        for arg in kwargs.values():
            values.extend(arg if isinstance(arg, list) else [])
    return [v["site"] for v in values if isinstance(v, dict) and isinstance(v.get("site"), int)]


def _exact(group: Sequence[ParamFinding], name: str) -> object | None:
    for f in group:
        if f.field == name and f.exact:
            return f.values[0]
    return None


def _bits(group: Sequence[ParamFinding]) -> int | None:
    for f in group:
        if f.field == "key_size" and f.exact and isinstance(f.values[0], int):
            return f.values[0] * 8 if f.unit == "bytes" else f.values[0]
    return None


def identify(group: Sequence[ParamFinding]) -> tuple[str, CryptoParameters] | None:
    """The algorithm and parameters one call site's findings establish, or None."""
    algorithm = next((f.algorithm for f in group if f.algorithm), "")
    if not algorithm:
        return None
    key_size = _bits(group)
    mode = _exact(group, "mode")
    curve = _exact(group, "curve")
    digest = _exact(group, "hash_algorithm")
    padding = _exact(group, "padding")
    split = _SPLIT.match(algorithm)
    if split is not None:
        algorithm = split.group(1)
        if split.group(2) and key_size is None:
            key_size = int(split.group(2))
        if split.group(3) and mode is None:
            mode = split.group(3)
    if algorithm == "EC" and curve in _KEY_NAMED:
        algorithm = str(curve)
    if algorithm == "TLS":
        version = _exact(group, "tls_versions")
        if isinstance(version, str) and re.match(r"^(TLS|SSL) \d", version):
            kind, number = version.split(" ", 1)
            algorithm = f"{kind}v{number.removesuffix('.0') if kind == 'SSL' else number}"
    return algorithm, CryptoParameters(
        key_size=key_size,
        curve=str(curve) if curve is not None else None,
        mode=str(mode) if mode is not None else None,
        padding=str(padding) if padding is not None else None,
        hash_algorithm=str(digest) if digest is not None else None,
    )


def evidence_from(
    facts: Sequence[Fact],
    report: ParameterReport,
    *,
    artifact_path: str,
    containment: tuple[str, ...],
    next_id: Callable[[], str],
    method: str,
    provided_by: ProvidedBy | None = None,
) -> list[EvidenceRecord]:
    """One record per call site that names an algorithm (see the module docstring)."""
    by_call = {(str(f.get("caller")), str(f.get("address"))): f for f in facts}
    site_call: dict[tuple[str, int], tuple[str, str]] = {}
    for key, fact in by_call.items():
        for site in _sites(fact):
            site_call[(key[0], site)] = key
    groups: dict[tuple[str, str], list[ParamFinding]] = {}
    for finding in report.findings:
        groups.setdefault((finding.caller, finding.address), []).append(finding)

    absorbed: set[tuple[str, str]] = set()
    inherited: dict[tuple[str, str], list[ParamFinding]] = {}
    for key, group in groups.items():
        if not any(f.field in _ABSORBING and f.source == "argument" for f in group):
            continue
        outer = by_call.get(key)
        for site in _argument_sites(outer) if outer is not None else []:
            inner = site_call.get((key[0], site))
            if inner is None or inner not in groups:
                continue
            absorbed.add(inner)
            inherited.setdefault(key, []).extend(f for f in groups[inner] if f.field == "key_size")

    out: list[EvidenceRecord] = []
    for key, group in groups.items():
        if key in absorbed:
            continue
        found = identify(group + inherited.get(key, []))
        if found is None:
            continue
        algorithm, parameters = found
        fact = by_call.get(key, {})
        line = fact.get("line")
        module = str(fact.get("module", ""))
        out.append(
            build_algorithm_evidence(
                evidence_id=next_id(),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=Location(
                    file=module or None,
                    line=line if isinstance(line, int) else None,
                    function=key[0],
                ),
                algorithm=SpecificAlgorithm(name=algorithm),
                evidence_type=EvidenceType.STATIC,
                producer_module="M2",
                producer_tier=SpecificAlgorithmTier.CALL_SITE,
                confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
                operation=group[0].operation or None,
                parameters=parameters,
                detection_method=f"{method}:{group[0].symbol}",
                provided_by=provided_by,
            )
        )
    return out


def analyze_code(
    code: CodeObject,
    module: str,
    *,
    unit: str,
    artifact_path: str,
    containment: tuple[str, ...],
    next_id: Callable[[], str],
    is_package: bool = False,
    bundled: bool = False,
    method: str = "python-bytecode",
) -> PythonResult:
    """Facts, the parameter report and the evidence of one module. `bundled`: the module came
    out of a bundle (PyInstaller), where the standard library is the bundle's runtime."""
    if module and is_provider_internal(module):
        return PythonResult(skipped=f"{module}: crypto library implementation")
    if bundled and module and top_package(module) in STDLIB_MODULES:
        return PythonResult(skipped=f"{module}: the bundled interpreter's standard library")
    graph: dict[str, CodeNode] = {}
    facts = code_facts(code, module, is_package=is_package, graph=graph)
    report = build_bytecode_report(unit, facts, is_python_crypto_api, "python")
    evidence = evidence_from(
        facts,
        report,
        artifact_path=artifact_path,
        containment=containment,
        next_id=next_id,
        method=method,
    )
    reports = [report] if report.findings or report.unclassified else []
    return PythonResult(evidence=evidence, reports=reports, graph=graph)


# --- Nuitka: per-module candidates from the constants blob (python/nuitka.py) ----------------


def _rule_symbols() -> dict[str, str]:
    from cbom_binary_scanner._internal.params.rules import load_rules

    out: dict[str, str] = {}
    for rule in load_rules("python").rules:
        if not rule.algorithm:
            continue
        for symbol in rule.symbols:
            if not symbol.endswith("="):
                out.setdefault(symbol, rule.algorithm)
    return out


def _text_names() -> dict[str, str]:
    from cbom_binary_scanner._internal.params import python_decode as pd

    names = dict(pd._HASHES)  # "sha256" -> SHA-256 (hashlib.new names)
    names.update({k.lower(): v for k, v in pd._CURVES.items()})  # "p256", "secp384r1"
    return names  # keys as `candidates` normalises texts: lower case, [a-z0-9_] only


def nuitka_evidence(
    data: bytes,
    *,
    artifact_path: str,
    containment: tuple[str, ...],
    next_id: Callable[[], str],
) -> tuple[list[EvidenceRecord], str] | None:
    """Candidate algorithms of a Nuitka-compiled program, or None if `data` is not one. The
    second value says what was read, for the coverage record."""
    from cbom_binary_scanner._internal.python.nuitka import candidates, find_constants

    modules = find_constants(data)
    if modules is None:
        return None
    application = [
        m
        for m in modules
        if m.name != "__parents_main__"  # Nuitka's copy of __main__ for multiprocessing
        and (m.name == "__main__" or top_package(m.name) not in STDLIB_MODULES)
    ]
    found = candidates(application, _rule_symbols(), _text_names(), skip=PROVIDER_PACKAGES)
    records = [
        build_algorithm_evidence(
            evidence_id=next_id(),
            artifact_path=artifact_path,
            containment_chain=containment,
            location=Location(file=c.module),
            algorithm=SpecificAlgorithm(name=c.algorithm),
            evidence_type=EvidenceType.STATIC,
            producer_module="M2",
            producer_tier=SpecificAlgorithmTier.DECLARATION_TEXTUAL_REFERENCE,
            confidence=score(SpecificAlgorithmTier.DECLARATION_TEXTUAL_REFERENCE, 0),
            detection_method=f"nuitka-constants:{c.reason}",
        )
        for c in found
    ]
    detail = (
        f"{len(modules)} compiled modules' constants read; {len(found)} candidate algorithm "
        "references (per module, not per call: values need the machine code)"
    )
    return records, detail
