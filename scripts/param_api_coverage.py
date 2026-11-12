"""API coverage of the C call-site parameter rules against the knowledge base (plan section 7.1).

For one library: the APIs the QuantShield knowledge base marks `decision_point` (the call that
chooses an algorithm or a parameter), minus accessors, and which of them a rule reads -- by
name, through the macro it is (`openssl.<api>.via.<function>`), or through the API it is an
alias of. Seconds, no binaries.

Go (dossier 0019): the knowledge base's Go decision points (standard library, x/crypto,
golang-jwt). Covered means a rule reads an argument or struct field. Explained: the call takes
no argument but randomness (`sha3.New256`, `ecdh.P256`), or `go_api.NO_PARAMETER` says why no
argument chooses a parameter; anything else is missing. A decision point Go's API does not have
(checked against the listing and the vendored module source) is a knowledge-base error: listed,
and left out of the denominator.

    python scripts/param_api_coverage.py                  # every library with rules
    python scripts/param_api_coverage.py --library openssl --min 90
"""

from __future__ import annotations

import argparse
import csv
import json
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
from cbom_binary_scanner._internal.params.go_api import (  # noqa: E402
    NO_PARAMETER as GO_NO_PARAMETER,
)
from cbom_binary_scanner._internal.params.go_api import GoApi, load_go_api  # noqa: E402
from cbom_binary_scanner._internal.params.go_source_api import add_go_source  # noqa: E402
from cbom_binary_scanner._internal.params.jvm_api import no_parameter  # noqa: E402
from cbom_binary_scanner._internal.params.python_api import (  # noqa: E402
    NO_PARAMETER as PYTHON_NO_PARAMETER,
)
from cbom_binary_scanner._internal.params.rules import load_rules  # noqa: E402

# Library -> (rules language, rule-id prefix). Extended as each workstream adds rules.
LIBRARIES = {
    "openssl": ("c", "openssl"),
    "windows_cng": ("c", "win"),
    "windows_cryptoapi": ("c", "win"),
    "windows_schannel": ("c", "win"),
    "mbedtls": ("c", "mbedtls"),
    "mbedtls_psa": ("c", "mbedtls"),
    "liboqs": ("c", "liboqs"),  # dossier 0025
    "libsodium": ("c", "sodium"),  # dossier 0026
    "libargon2": ("c", "argon2"),  # dossier 0026
    "s2n": ("c", "s2n"),  # dossier 0029
    "nss": ("c", "nss"),  # dossier 0030
    # C++ (dossier 0031): the KB's dotted names, as the qualified names the rules use.
    "botan": ("c", "botan"),
    "qt": ("c", "qt"),
    # Java (dossier 0023): the knowledge base's library names, JVM rules (`owner.member`).
    "jdk_crypto_core": ("jvm", "java"),
    "javax_xml_crypto": ("jvm", "java"),
    "android-keystore": ("jvm", "java"),
    # .NET (dossier 0023): the BCL; rules (`Namespace/Type.Method`) generated from the KB.
    "dotnet": ("dotnet", "qs.dotnet"),
    # Go (dossier 0019): standard library, golang.org/x/crypto, golang-jwt.
    **{f"go:{lib}": ("go", "pqca.go") for lib in ("go_std", "go_x_crypto", "golang-jwt")},
    # Python (dossier 0024): the KB's Python libraries (paramiko / jwcrypto excluded, decision 1).
    **{
        f"python:{lib}": ("python", "kb.py")
        for lib in (
            "argon2-cffi",
            "authlib",
            "bcrypt",
            "cryptography",
            "ecdsa",
            "josepy",
            "liboqs-python",
            "m2crypto",
            "passlib",
            "pgpy",
            "pycryptodome",
            "pyjwt",
            "pynacl",
            "pyopenssl",
            "pysodium",
            "python-gnupg",
            "python-jose",
            "rsa",
            "stdlib",
            "tink",
        )
    },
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
    kb_errors: tuple[str, ...] = ()  # decision points the library's API does not have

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


def go_api() -> GoApi:
    api = load_go_api(_latest("go-crypto-api") / "api")
    return add_go_source(api, _latest("go-thirdparty-crypto"))


def go_decision_points(library: str) -> list[str]:
    """Linker-style names; the KB writes golang-jwt v3 by its package name (`jwt.Parse`)."""
    name = library.split(":", 1)[1]
    path = _latest("qs-knowledge-base-go") / "Go" / f"{name}_crypto_api_spec.csv"
    with open(path, encoding="utf-8") as f:
        names = [r["function_name"] for r in csv.DictReader(f) if r["role"] == "decision_point"]
    names = [f"github.com/golang-jwt/{n}" if n.startswith("jwt.") else n for n in names]
    return list(dict.fromkeys(names))


def _in_go_api(api: GoApi, name: str) -> bool:
    package, _, member = name.rpartition(".")
    return name in api.funcs or name in api.variables or (package, member) in api.type_kinds


def _only_randomness(params: tuple[str, ...]) -> bool:
    return all(p == "io.Reader" for p in params)


def python_decision_points(library: str) -> list[str]:
    name = library.split(":", 1)[1]
    path = _latest("qs-knowledge-base-python") / "Python" / f"{name}_crypto_api_spec.csv"
    with open(path, encoding="utf-8") as f:
        names = [r["function_name"] for r in csv.DictReader(f) if r["role"] == "decision_point"]
    return list(dict.fromkeys(names))


def cpp_decision_points(library: str) -> list[str]:
    """Botan / Qt: the KB's decision points under their qualified C++ names."""
    tables = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "src"
            / "cbom_binary_scanner"
            / "_internal"
            / "params"
            / f"{library}_tables_generated.json"
        ).read_text("utf-8")
    )
    names: dict[str, str] = tables["kb_names"]
    explained: dict[str, str] = tables["no_parameter"]
    points = set(names.values()) | {n.replace(".", "::") for n in explained}
    return sorted(points)


def decision_points(library: str) -> list[str]:
    if library in ("botan", "qt"):
        return cpp_decision_points(library)
    if LIBRARIES[library][0] == "python":
        return python_decision_points(library)
    if LIBRARIES[library][0] == "jvm":
        return java_decision_points(library)
    if LIBRARIES[library][0] == "dotnet":
        return sorted(DOTNET_DECISIONS)
    if LIBRARIES[library][0] == "go":
        return go_decision_points(library)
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

    # Python: covered means a rule reads an argument; a rule whose call is itself the algorithm
    # (`hashlib.sha256`, `ec.SECP384R1`, `Ed25519PrivateKey.generate`) is explained by that.
    states = {s for r in rules if r.algorithm or r.implies for s in r.symbols}

    if language == "go":  # a struct rule (`crypto/tls.Config`) reads fields, not arguments
        reads |= {r.struct for r in rules if r.struct_fields}
        states |= {r.struct for r in rules if r.struct and (r.algorithm or r.implies)}

    def covered(api: str) -> bool:
        if language in ("dotnet", "python", "go"):
            return api in reads
        if api in API_ALIASES:
            return covered(API_ALIASES[api])
        return (
            api in symbols
            or f"{prefix}.{api}" in ids
            or any(i.startswith(f"{prefix}.{api}.via.") for i in ids)
        )

    points = decision_points(library)
    kb_errors: tuple[str, ...] = ()
    no_choice: set[str] = set()  # Go calls whose only arguments are randomness, if any
    if language == "go":
        api_listing = go_api()
        kb_errors = tuple(p for p in points if not _in_go_api(api_listing, p))
        points = [p for p in points if p not in kb_errors]
        no_choice = {
            p
            for p in points
            if p in api_listing.variables
            or (p in api_listing.funcs and _only_randomness(api_listing.funcs[p].params))
        }

    def explained(api: str) -> bool:
        if language == "python":
            return api in states or api in PYTHON_NO_PARAMETER
        if language == "go":
            return api in no_choice or api in GO_NO_PARAMETER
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
        kb_errors,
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
                PYTHON_NO_PARAMETER.get(api)
                or GO_NO_PARAMETER.get(api)
                or (
                    "the call names the algorithm; no argument chooses a parameter"
                    if LIBRARIES[library][0] in ("python", "go")
                    else ""
                )
                or EXPLAINED.get(api)
                or no_parameter(api)
                or dotnet_no_parameter(api)
                or kb_reason(library, api)
            )
            print(f"  explained  {api}: {reason}")
        for api in c.missing:
            print(f"  MISSING    {api}")
        for api in c.kb_errors:
            print(f"  KB ERROR   {api}: not in the library's API (left out of the count)")
        failed |= c.percent < args.min
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
