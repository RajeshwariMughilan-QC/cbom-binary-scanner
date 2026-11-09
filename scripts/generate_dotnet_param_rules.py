"""Generate the .NET call-site parameter rules from the knowledge base (dossier 0023).

Input (vendored, pinned): vendor/qs-knowledge-base-managed/<date>/CSharp/dotnet_crypto_api_spec.csv,
the user's KB of the BCL crypto API (System.Security.Cryptography, System.Net.Security): every
decision point (a factory, a constructor, a KDF, a TLS handshake) and every event (encrypt,
sign, hash ...) with the algorithm its class names.

Outputs:
  src/cbom_binary_scanner/_internal/params/dotnet_rules_kb.toml   one rule per KB row: the
      algorithm the class names and the operation; no arguments. The arguments (key sizes,
      curves, paddings, hashes, TLS versions) are read by params/dotnet_rules.toml, which
      `extends` these rules: the KB says what a call is, not where its parameters are.
  src/cbom_binary_scanner/_internal/params/dotnet_api_generated.py   the decision points: a
      call to one that no rule reads is reported as unclassified.

No public rule set covers .NET's crypto API (sonar-cryptography reads Java, Python and Go;
CrySL Java; CodeQL's quantum models C/C++ and Java -- dossier 0023), so the KB is the source.
The KB's rows without a namespace (`SslStream.AuthenticateAsClient`) are for source scanners;
CIL always names the namespace, so only qualified rows are read.

Symbols use `/` between namespace parts, as `managed/cil_facts.py` writes them:
`System/Security/Cryptography/RSA.Create`; a constructor is `<ctor>`.

    python scripts/generate_dotnet_param_rules.py           # write
    python scripts/generate_dotnet_param_rules.py --check   # exit 1 if stale
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "qs-knowledge-base-managed"
PARAMS = ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params"
OUTPUT = PARAMS / "dotnet_rules_kb.toml"
API_OUTPUT = PARAMS / "dotnet_api_generated.py"
_LIBRARIES = ("dotnet",)  # the BCL; BouncyCastle .NET and the JWT library come later

# The Go generator's TOML writer (scripts/generate_go_param_rules.py).
_spec = importlib.util.spec_from_file_location(
    "generate_go_param_rules", ROOT / "scripts" / "generate_go_param_rules.py"
)
assert _spec is not None and _spec.loader is not None
_go = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _go
_spec.loader.exec_module(_go)

sys.path.insert(0, str(ROOT / "src"))
from cbom_binary_scanner._internal.managed.dotnet_parameters import (  # noqa: E402
    CONSTRUCTED_TYPES,
    FACTORY_TYPES,
)

RuleDict = dict[str, object]
# KB event types and categories -> the schema's operations (params/schema.py OPERATIONS).
_OPERATIONS = {
    "encrypt": "encrypt", "decrypt": "decrypt", "sign": "sign", "verify": "verify",
    "digest": "digest", "mac": "mac", "key_agreement": "key-agreement", "random": "generate",
    "keygen": "keygen", "kdf": "derive", "tls": "config",
}  # fmt: skip
# A type's algorithm is the name the scanner's own .NET identification gives it
# (`managed/dotnet_parameters.py`: TripleDES, SHA256, HMAC-SHA256), so a call site lands on
# the component that identification made; the KB's hint (3DES, SHA-256) only for types it does
# not name. SymmetricAlgorithm / HashAlgorithm are abstract: the object's creating call names it.


def snapshot() -> Path:
    return sorted(p for p in VENDOR.iterdir() if p.is_dir())[-1]


def kb_rows() -> list[dict[str, str]]:
    path = snapshot() / "CSharp" / "dotnet_crypto_api_spec.csv"
    with open(path, encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["library"] in _LIBRARIES]
    return [r for r in rows if "." in r["header"]]  # qualified rows only (see the module)


def symbol(row: dict[str, str], namespaces: set[str]) -> str:
    """A row's call in `cil_facts` form. A row whose header is a namespace is a constructor
    (`System.Security.Cryptography` + `...AesManaged`); otherwise the header is the type."""
    name = row["function_name"]
    if row["header"] in namespaces:
        return f"{name.replace('.', '/')}.<ctor>"
    owner, method = name.rsplit(".", 1)
    return f"{owner.replace('.', '/')}.{method}"


def _rule_id(sym: str) -> str:
    owner, method = sym.rsplit(".", 1)
    method = "ctor" if method == "<ctor>" else method
    return f"qs.dotnet.{owner.rsplit('/', 1)[-1]}.{method}".lower()


def build() -> tuple[str, list[str]]:
    rows = kb_rows()
    headers = {r["header"] for r in rows}
    namespaces = {h for h in headers if any(o.startswith(h + ".") for o in headers)}
    type_algorithm: dict[str, str] = {**FACTORY_TYPES, **CONSTRUCTED_TYPES}
    for row in rows:
        if row["algorithm_hint"]:
            owner = symbol(row, namespaces).rsplit(".", 1)[0].rsplit("/", 1)[-1]
            type_algorithm.setdefault(owner, row["algorithm_hint"])
    date = snapshot().name
    rules: dict[str, RuleDict] = {}
    decisions: set[str] = set()
    for row in rows:
        sym = symbol(row, namespaces)
        owner = sym.rsplit(".", 1)[0].rsplit("/", 1)[-1]
        rule: RuleDict = {
            "id": _rule_id(sym),
            "origin": f"qs-knowledge-base-managed@{date}:dotnet_crypto_api_spec.csv",
            "symbols": [sym],
        }
        algorithm = type_algorithm.get(owner, row["algorithm_hint"])
        if algorithm:
            rule["algorithm"] = algorithm
        operation = _OPERATIONS.get(row["event_type"] or row["category"], "")
        if operation:
            rule["operation"] = operation
        rule["note"] = re.sub(r"\s+", " ", row["reason"]).strip()
        rules.setdefault(str(rule["id"]), rule)
        if row["role"] == "decision_point":
            decisions.add(sym)
    header = "\n".join(
        [
            "# GENERATED by scripts/generate_dotnet_param_rules.py (dossier 0023). Do not edit:",
            "# override in dotnet_rules.toml with `extends` / `replaces`.",
            "#",
            f"# From vendor/qs-knowledge-base-managed/{date}/CSharp/dotnet_crypto_api_spec.csv:",
            "# what each BCL call is (the algorithm its class names, the operation). Symbols are",
            "# `Namespace/Parts/Type.Method` (`<ctor>`: a constructor); the arguments are read by",
            f"# the hand-written rules that extend these. {len(rules)} rules.",
        ]
    )
    ordered = [rules[k] for k in sorted(rules)]
    return _go.emit(ordered, header), sorted(decisions)


def render_api(decisions: list[str]) -> str:
    return "\n".join(
        [
            '""".NET crypto API decision points -- GENERATED, do not edit.',
            "",
            "Written by scripts/generate_dotnet_param_rules.py.",
            "From vendor/qs-knowledge-base-managed (dossier 0023): the calls that choose an",
            f"algorithm or parameter, for: {', '.join(_LIBRARIES)}.",
            'A call to one that no rule reads is reported as unclassified."""',
            "",
            "from __future__ import annotations",
            "",
            "DOTNET_DECISIONS: frozenset[str] = frozenset(",
            "    {",
            *(f'        "{name}",' for name in decisions),
            "    }",
            ")",
            "",
        ]
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text, decisions = build()
    outputs = ((OUTPUT, text), (API_OUTPUT, render_api(decisions)))
    if args.check:
        stale = [p for p, body in outputs if not p.is_file() or p.read_text("utf-8") != body]
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, body in outputs:
        path.write_text(body, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.name}: {text.count('[[rule]]')} rules; {len(decisions)} decision points")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
