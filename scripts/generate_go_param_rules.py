"""Generate `params/go_rules_pqca.toml` from PQCA/sonar-cryptography's Go detection rules.

The vendored rules (`vendor/sonar-cryptography-go-rules/<date>/`, Apache-2.0) are Java: one
`DetectionRuleBuilder` chain per API. Each chain is read as a sequence of calls -- which package
and functions, what the call is detected as, and which arguments carry what -- and written in
the scanner's rule schema (`params/schema.py`), keeping each rule's origin.

Go's API listing (`vendor/go-crypto-api`) supplies what the Java leaves implicit: the full
package path of `ecdh.Curve`, whether a type is an interface (its methods are matched on any
implementation) and whether a method has a pointer receiver (its linker name differs).

A construct this script does not know fails the run rather than being skipped silently; the
ones it knowingly cannot express are listed in `_UNEXPRESSED` and kept as a note on the rule.

    python scripts/generate_go_param_rules.py            # regenerate
    python scripts/generate_go_param_rules.py --check    # fail if the TOML is stale
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.params.go_api import GoApi, load_go_api  # noqa: E402

RULES_VENDOR = REPO_ROOT / "vendor" / "sonar-cryptography-go-rules"
API_VENDOR = REPO_ROOT / "vendor" / "go-crypto-api"
OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params" / "go_rules_pqca.toml"

_STATEMENT = re.compile(
    r"IDetectionRule<Tree>\s+(?P<name>\w+)\s*=\s*"
    r"new DetectionRuleBuilder<Tree>\(\)(?P<chain>.*?);\s*\n",
    re.S,
)
_CALL = re.compile(r"\.(\w+)\(")

_CONTEXT_KIND = {
    "KeyContext": "key",
    "CipherContext": "cipher",
    "DigestContext": "digest",
    "SignatureContext": "signature",
    "ProtocolContext": "protocol",
    "PRNGContext": "rng",
    "MacContext": "mac",
}
_ACTIONS = {
    "SignatureAction.Action.SIGN": "sign",
    "SignatureAction.Action.VERIFY": "verify",
    "KeyAction.Action.PRIVATE_KEY_GENERATION": "keygen",
    "KeyAction.Action.PUBLIC_KEY_GENERATION": "keygen",
    "KeyAction.Action.ENCAPSULATION": "encapsulate",
    "KeyAction.Action.DECAPSULATION": "decapsulate",
    "CipherAction.Action.ENCRYPT": "encrypt",
}
_DEFAULT_OPERATION = {"digest": "digest", "mac": "mac", "rng": "generate", "protocol": "config"}
_NAME_OPERATION = (
    ("GenerateKey", "keygen"),
    ("NewKeyFromSeed", "keygen"),
    ("Encrypt", "encrypt"),
    ("Decrypt", "decrypt"),
    ("Sign", "sign"),
    ("Verify", "verify"),
    ("Encapsulate", "encapsulate"),
    ("Decapsulate", "decapsulate"),
    ("Sum", "digest"),
    ("Key", "derive"),
    ("Extract", "derive"),
    ("Expand", "derive"),
)
_MODES = {"GCM", "CBC", "CFB", "CTR", "OFB"}
_CURVES = {
    "P-224": "P-224",
    "P-256": "P-256",
    "P-384": "P-384",
    "P-521": "P-521",
    "P256": "P-256",
    "P384": "P-384",
    "P521": "P-521",
    "X25519": "X25519",
}
_ALGORITHM_NAMES = {
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "NATIVEPRNG": "RNG",
}
# Context tags that name a kind of algorithm rather than one (`KEM`, `KDF`, `EC`): an algorithm
# for such a rule comes from its rule file instead.
_GENERIC_KINDS = {"EC", "KEM", "KDF"}
_FAMILY_ALGORITHM = {"HKDF": "HKDF", "RC4": "RC4"}
# Factories that name a parameter, and how its value is read.
_PARAM_FACTORIES = {
    "SaltSizeFactory": ("salt_size", "bytes"),
    "IterationCountFactory": ("iterations", ""),
}
# Constructs PQCA uses that the rule schema cannot (yet) express. Kept as a note, not dropped.
_UNEXPRESSED = {
    "AlgorithmParameterFactory": "DSA L/N parameter set (dsa.ParameterSizes) not decoded"
}


def _args_at(chain: str, start: int) -> tuple[str, int]:
    """The text between the parenthesis at `start` and its match, and the index after it."""
    depth = 0
    for i in range(start, len(chain)):
        depth += chain[i] == "("
        depth -= chain[i] == ")"
        if depth == 0:
            return chain[start + 1 : i], i + 1
    raise ValueError("unbalanced parentheses in rule chain")


def calls(chain: str) -> list[tuple[str, str]]:
    """`.forMethods("New").withMethodParameter("int")` -> [("forMethods", '"New"'), ...]."""
    out, pos = [], 0
    while (m := _CALL.search(chain, pos)) is not None:
        args, pos = _args_at(chain, m.end() - 1)
        out.append((m.group(1), args.strip()))
    return out


def strings(args: str) -> list[str]:
    return re.findall(r'"([^"]*)"', args)


def _rule_id(file: str, name: str) -> str:
    return f"pqca.go.{file.removeprefix('GoCrypto').lower()}.{name.lower()}"


def _symbols(
    types: list[str], methods: list[str], api: GoApi, problems: list[str], where: str
) -> tuple[list[str], list[str]]:
    exact: list[str] = []
    globs: list[str] = []
    for typ in types:
        for method in methods:
            if "/" in typ and "." not in typ.rsplit("/", 1)[-1]:  # a package path
                exact.append(f"{typ}.{method}")
                continue
            short, _, type_name = typ.lstrip("*").rpartition(".")
            package = api.package_named(short)
            if package is None:
                problems.append(f"{where}: unknown package for type {typ!r}")
                continue
            if api.type_kinds.get((package, type_name)) == "interface":
                globs.append(f"{package}.*.{method}")
                continue
            found = api.methods_of(package, type_name, method)
            if not found:
                problems.append(f"{where}: {package}.{type_name}.{method} is not in Go's API")
            exact.extend(f.symbol for f in found)
    return sorted(set(exact)), sorted(set(globs))


def convert(
    file: str, name: str, chain: str, api: GoApi, problems: list[str], commit: str
) -> dict[str, object]:
    where = f"{file}.{name}"
    rule: dict[str, object] = {
        "id": _rule_id(file, name),
        "origin": f"pqca/sonar-cryptography@{commit[:7]}:{where}",
    }
    types: list[str] = []
    methods: list[str] = []
    params: list[dict[str, object]] = []
    struct_fields: list[dict[str, object]] = []
    links: list[dict[str, object]] = []
    notes: list[str] = []
    top_value = ""
    action = ""
    kind = ""
    arg = 0
    param_types: list[str] = []
    for call, args in calls(chain):
        if call == "forObjectTypes":
            types = strings(args)
        elif call == "forMethods":
            methods = strings(args)
        elif call == "forConstructor":  # a composite literal of the type: its fields are read
            methods = []
        elif call == "withMethodParameter":
            arg += 1
            param_types.append(strings(args)[0])
        elif call == "shouldBeDetectedAs":
            factory = re.match(r"new (\w+)<>\((.*)\)$", args, re.S)
            if factory is None:
                problems.append(f"{where}: unreadable detection {args!r}")
                continue
            fname, fargs = factory.groups()
            if arg == 0:
                if fname == "ValueActionFactory":
                    top_value = strings(fargs)[0]
                elif fname in ("SignatureActionFactory", "KeyActionFactory", "CipherActionFactory"):
                    action = _ACTIONS.get(fargs.strip(), "")
                    if not action:
                        problems.append(f"{where}: unknown action {fargs!r}")
                elif fname != "KeySizeFactory":
                    problems.append(f"{where}: unknown top-level factory {fname}")
                continue
            ptype = param_types[arg - 1]
            target = struct_fields if not methods else params
            if fname == "KeySizeFactory":
                unit = "bits" if "BIT" in fargs else "bytes"
                spec: dict[str, object] = {
                    "field": "key_size",
                    "unit": unit,
                    "decode": "slice_len" if ptype.startswith("[]") else "int",
                }
            elif fname in _PARAM_FACTORIES:
                field, unit = _PARAM_FACTORIES[fname]
                spec = {"field": field, "decode": "slice_len" if ptype.startswith("[]") else "int"}
                if unit:
                    spec["unit"] = unit
            elif fname == "CipherSuiteFactory":
                spec = {"field": "cipher_suites", "decode": "tls_cipher_suites"}
            elif fname == "ProtocolFactory":
                spec = {"field": "tls_versions", "decode": "tls_version"}
            elif fname in _UNEXPRESSED:
                notes.append(f"argument {arg}: {_UNEXPRESSED[fname]}")
                continue
            else:
                problems.append(f"{where}: unknown parameter factory {fname}")
                continue
            if target is struct_fields:
                struct_fields.append({"name": ptype, **spec})
            else:
                params.append({"arg": arg, **spec})
        elif call == "addDependingDetectionRules":
            targets = [_rule_id(file, n) for n in re.findall(r"\b([A-Z][A-Z0-9_]+)\b", args)]
            targets += [
                f"pqca.go.{c.removeprefix('GoCrypto').lower()}.*"
                for c in re.findall(r"(GoCrypto\w+)\.class", args)
            ]
            if arg and targets:
                links.append({"arg": arg, "rules": targets})
        elif call == "buildForContext":
            ctx = re.match(r"new (\w+)\(", args)
            kind = _CONTEXT_KIND.get(ctx.group(1), "") if ctx else ""
            if ctx is None or not kind:
                problems.append(f"{where}: unknown context {args!r}")
            if (k := re.search(r'"kind",\s*"([^"]+)"', args)) is not None:
                rule["context_kind"] = k.group(1)
        elif call in (
            "createDetectionRule",
            "inBundle",
            "withoutDependingDetectionRules",
            "withDependingDetectionRules",
            "withoutParameters",
            "asChildOfParameterWithId",
            "of",
            "rulesOf",
            "stream",
            "List",
            "Map",
        ):
            continue
        else:
            problems.append(f"{where}: unknown builder call .{call}()")

    implies: dict[str, str] = {}
    if top_value in _MODES:
        implies["mode"] = top_value
    elif top_value in _CURVES:
        implies["curve"] = _CURVES[top_value]
        if rule.get("context_kind") not in (None, "EC"):
            rule["algorithm"] = str(rule["context_kind"])
    elif top_value:
        rule["algorithm"] = _ALGORITHM_NAMES.get(top_value, top_value)
    if "algorithm" not in rule and not implies:
        # A rule detected by an action (sign, encapsulate) names its algorithm only in its
        # context tag -- or, for the generic tags, in its file and name.
        tag = str(rule.get("context_kind", ""))
        family = file.removeprefix("GoCrypto")
        if tag and tag not in _GENERIC_KINDS:
            rule["algorithm"] = tag
        elif family == "MLKEM":
            rule["algorithm"] = "ML-KEM-1024" if name.endswith("1024") else "ML-KEM-768"
        elif family in _FAMILY_ALGORITHM:
            rule["algorithm"] = _FAMILY_ALGORITHM[family]
    rule["kind"] = kind
    operation = action or _DEFAULT_OPERATION.get(kind, "")
    if not operation:
        operation = next(
            (op for prefix, op in _NAME_OPERATION if any(m.startswith(prefix) for m in methods)), ""
        )
    rule["operation"] = operation

    if methods:
        exact, globs = _symbols(types, methods, api, problems, where)
        found = [api.funcs[s] for s in exact if s in api.funcs]
        if exact:
            rule["symbols"] = exact
        if globs:
            rule["symbol_globs"] = globs
        if found:
            rule["since"] = min((f.since for f in found), key=lambda r: (len(r), r))
        if any(f.generic for f in found):
            notes.append("generic: a binary's call passes a hidden dictionary first")
    else:
        rule["struct"] = types[0]
    if implies:
        rule["implies"] = implies
    if params:
        rule["param"] = params
    if struct_fields:
        rule["struct_field"] = struct_fields
    if links:
        rule["link"] = links
    if notes:
        rule["note"] = "; ".join(notes)
    return rule


def _value(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {_value(x)}" for k, x in v.items()) + " }"
    raise TypeError(type(v))


def emit(rules: list[dict[str, object]], header: str) -> str:
    out = [header, ""]
    for rule in rules:
        out.append("[[rule]]")
        tables = []
        for key, value in rule.items():
            if isinstance(value, list) and value and isinstance(value[0], dict):
                tables.append((key, value))
            else:
                out.append(f"{key} = {_value(value)}")
        for key, items in tables:
            for item in items:
                out.append(f"[[rule.{key}]]")
                out.extend(f"{k} = {_value(v)}" for k, v in item.items())
        out.append("")
    return "\n".join(out)


def generate() -> tuple[str, list[str]]:
    snapshot = sorted(p for p in RULES_VENDOR.iterdir() if p.is_dir())[-1]
    api_dir = sorted(p for p in API_VENDOR.iterdir() if p.is_dir())[-1] / "api"
    manifest = tomllib.loads((snapshot / "MANIFEST.toml").read_text(encoding="utf-8"))
    commit = re.search(r"sonar-cryptography/([0-9a-f]{40})/", manifest["file"][0]["url"]).group(1)  # type: ignore[union-attr]
    api = load_go_api(api_dir)
    problems: list[str] = []
    rules: list[dict[str, object]] = []
    for java in sorted(snapshot.glob("GoCrypto*.java")):
        for m in _STATEMENT.finditer(java.read_text(encoding="utf-8")):
            rules.append(
                convert(java.stem, m.group("name"), m.group("chain"), api, problems, commit)
            )
    rules.sort(key=lambda r: str(r["id"]))
    header = (
        "# GENERATED by scripts/generate_go_param_rules.py -- do not edit by hand.\n"
        f"# Source: vendor/sonar-cryptography-go-rules/{snapshot.name}/\n"
        f"# (PQCA/sonar-cryptography @ {commit},\n"
        "# Apache-2.0, see LICENSE.txt there), converted to the schema in params/schema.py.\n"
        f"# Go API: vendor/go-crypto-api/{api_dir.parent.name}/api. {len(rules)} rules.\n"
        '# To change a rule, override it in go_rules.toml (replaces = "<id>") or disable it there.'
    )
    return emit(rules, header), problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true", help="fail if the committed TOML is stale")
    args = parser.parse_args(argv)
    text, problems = generate()
    for problem in problems:
        print("problem:", problem, file=sys.stderr)
    if problems:
        return 1
    tomllib.loads(text)  # the output must parse
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != text:
            print(
                f"{OUTPUT.relative_to(REPO_ROOT)} is stale; run scripts/generate_go_param_rules.py",
                file=sys.stderr,
            )
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT)}: {text.count('[[rule]]')} rules")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
