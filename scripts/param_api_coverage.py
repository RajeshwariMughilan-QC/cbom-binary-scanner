"""API coverage of the C call-site parameter rules against the knowledge base (plan section 7.1).

For one library: the APIs the QuantShield knowledge base marks `decision_point` (the call that
chooses an algorithm or a parameter), minus accessors, and which of them a rule reads -- by
name, through the macro it is (`openssl.<api>.via.<function>`), or through the API it is an
alias of. Seconds, no binaries.

    python scripts/param_api_coverage.py                  # every library with rules
    python scripts/param_api_coverage.py --library openssl --min 90
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cbom_binary_scanner._internal.params.c_api import NO_PARAMETER  # noqa: E402
from cbom_binary_scanner._internal.params.c_constants_generated import API_ALIASES  # noqa: E402
from cbom_binary_scanner._internal.params.dotnet_api import (  # noqa: E402
    no_parameter as dotnet_no_parameter,
)
from cbom_binary_scanner._internal.params.dotnet_api_generated import (  # noqa: E402
    DOTNET_DECISIONS,
)
from cbom_binary_scanner._internal.params.jvm_api import no_parameter  # noqa: E402
from cbom_binary_scanner._internal.params.rules import load_rules  # noqa: E402

# Library -> (rules language, rule-id prefix). Extended as each workstream adds rules.
LIBRARIES = {
    "openssl": ("c", "openssl"),
    "windows_cng": ("c", "win"),
    "windows_cryptoapi": ("c", "win"),
    "windows_schannel": ("c", "win"),
    "mbedtls": ("c", "mbedtls"),
    "mbedtls_psa": ("c", "mbedtls"),
    # Java (dossier 0023): the knowledge base's library names, JVM rules (`owner.member`).
    "jdk_crypto_core": ("jvm", "java"),
    "javax_xml_crypto": ("jvm", "java"),
    "android-keystore": ("jvm", "java"),
    # .NET (dossier 0023): the BCL; rules (`Namespace/Type.Method`) generated from the KB.
    "dotnet": ("dotnet", "qs.dotnet"),
}

# Not choices: reading or freeing an object, comparing, sizing.
_ACCESSOR = re.compile(r"(_free|_get0_|_get1_|_get_|_up_ref|_dup|_copy|_cmp|_size|Equal|Size)$")

EXPLAINED = NO_PARAMETER  # decision points with no parameter the schema records, and why


@dataclass(frozen=True)
class Coverage:
    library: str
    decision_points: tuple[str, ...]
    covered: tuple[str, ...]
    explained: tuple[str, ...]
    missing: tuple[str, ...]

    @property
    def percent(self) -> float:
        return 100.0 * len(self.covered) / max(1, len(self.decision_points))


def _latest(source: str) -> Path:
    return sorted(p for p in (ROOT / "vendor" / source).iterdir() if p.is_dir())[-1]


def java_decision_points(library: str) -> list[str]:
    """`owner.member` (JVM internal names) of a Java library's decision points."""
    path = _latest("qs-knowledge-base-managed") / "Java" / "java_calls.csv"
    names = []
    with open(path, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["library"] == library and r["role"] == "decision_point":
                member = "<init>" if r["kind"] == "CONSTRUCTOR" else r["member"]
                names.append(f"{r['class'].replace('.', '/')}.{member}")
    return list(dict.fromkeys(names))


def decision_points(library: str) -> list[str]:
    if LIBRARIES[library][0] == "jvm":
        return java_decision_points(library)
    if LIBRARIES[library][0] == "dotnet":
        return sorted(DOTNET_DECISIONS)
    path = _latest("qs-knowledge-base") / "C" / "crypto_api_spec" / f"{library}_crypto_api_spec.csv"
    with open(path, encoding="utf-8") as f:
        names = [r["function_name"] for r in csv.DictReader(f) if r["role"] == "decision_point"]
    return [n for n in dict.fromkeys(names) if not _ACCESSOR.search(n)]


def coverage(library: str) -> Coverage:
    language, prefix = LIBRARIES[library]
    rules = load_rules(language).rules
    symbols = {s for r in rules for s in r.symbols}
    ids = {r.id for r in rules}

    # .NET: every decision point has the KB's own rule (what the call is), so "covered" means a
    # rule reads an argument; one whose KB reason names no argument (`Aes.Create()`: the class
    # is the algorithm) is explained by that reason, one whose reason names one is missing.
    reads = {s for r in rules if r.params for s in r.symbols}
    kb_note = {s: r.note for r in rules if r.id.startswith("qs.") for s in r.symbols}

    def covered(api: str) -> bool:
        if language == "dotnet":
            return api in reads
        if api in API_ALIASES:
            return covered(API_ALIASES[api])
        return (
            api in symbols
            or f"{prefix}.{api}" in ids
            or any(i.startswith(f"{prefix}.{api}.via.") for i in ids)
        )

    points = decision_points(library)

    def explained(api: str) -> bool:
        if language == "dotnet":
            return dotnet_no_parameter(api) is not None or "argument" not in kb_note.get(
                api, "argument"
            )
        return api in EXPLAINED or (language == "jvm" and no_parameter(api) is not None)

    return Coverage(
        library,
        tuple(points),
        tuple(p for p in points if covered(p)),
        tuple(p for p in points if not covered(p) and explained(p)),
        tuple(p for p in points if not covered(p) and not explained(p)),
    )


def kb_reason(library: str, api: str) -> str:
    """The knowledge base's reason for a decision point (the generated rule's note)."""
    language = LIBRARIES[library][0]
    return next((r.note for r in load_rules(language).rules if api in r.symbols), "")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", choices=sorted(LIBRARIES), action="append")
    parser.add_argument("--min", type=float, default=0.0, help="fail below this percentage")
    args = parser.parse_args(argv)
    failed = False
    for library in args.library or sorted(LIBRARIES):
        c = coverage(library)
        print(
            f"{library}: {len(c.covered)}/{len(c.decision_points)} decision points have a rule "
            f"({c.percent:.0f}%); {len(c.explained)} explained, {len(c.missing)} missing"
        )
        for api in c.explained:
            reason = (
                EXPLAINED.get(api)
                or no_parameter(api)
                or dotnet_no_parameter(api)
                or kb_reason(library, api)
            )
            print(f"  explained  {api}: {reason}")
        for api in c.missing:
            print(f"  MISSING    {api}")
        failed |= c.percent < args.min
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
