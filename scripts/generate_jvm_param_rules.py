"""Generate the JVM (JCA, JSSE, Android keystore) call-site parameter rules (dossier 0023).

Inputs (vendored, pinned):
  vendor/sonar-cryptography-java-rules/<date>/java-detection-rules.txt   cbomkit/sonar-cryptography
      (Apache-2.0): its static `jca`, `ssl` and `random` detection rules -- the DSL the Go rules
      were generated from (dossier 0019).
  vendor/crysl-rules/<date>/<rule set>/rules.crysl.txt   CrySL (EPL-2.0, read only here): each
      class's EVENTS with named, typed arguments -- what sonar does not read.
  vendor/qs-knowledge-base-managed/<date>/Java/java_calls.csv   the user's KB: every
      rule's method must exist there with enough parameters (`validate`).

Output: src/cbom_binary_scanner/_internal/params/jvm_rules_pqca.toml. Hand-written additions and
corrections live in params/jvm_rules.toml (`extends` / `replaces`).

One rule per API and argument: where both sources read an argument, sonar's reading is kept and
CrySL's dropped; CrySL adds the arguments sonar does not read. CrySL's CONSTRAINTS are
recommendations (BSI key sizes), not API facts: not used.

Symbols are JVM internal names with the method: `javax/crypto/Cipher.getInstance`,
`javax/crypto/spec/PBEKeySpec.<init>`; `arg` counts the Java signature's parameters from 1.

    python scripts/generate_jvm_param_rules.py           # write
    python scripts/generate_jvm_param_rules.py --check   # exit 1 if stale or a rule is invalid
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
PARAMS = ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params"
OUTPUT = PARAMS / "jvm_rules_pqca.toml"
API_OUTPUT = PARAMS / "jvm_api_generated.py"
# Libraries whose decision points the JVM pass reports as unclassified when no rule reads them:
# the workstream's scope so far (dossier 0023, decision 3).
_IN_SCOPE = ("jdk_crypto_core", "javax_xml_crypto", "android-keystore")

# The Go generator's DSL tokenizer and TOML writer (scripts/generate_go_param_rules.py).
_spec = importlib.util.spec_from_file_location(
    "generate_go_param_rules", ROOT / "scripts" / "generate_go_param_rules.py"
)
assert _spec is not None and _spec.loader is not None
_go = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _go
_spec.loader.exec_module(_go)

RuleDict = dict[str, object]
_PACKAGES = ("jca", "ssl", "random")
_CRYSL_SETS = ("JavaCryptographicArchitecture", "BouncyCastle-JCA")


def _latest(source: str) -> Path:
    return sorted(p for p in (VENDOR / source).iterdir() if p.is_dir())[-1]


def sections(text: str) -> dict[str, str]:
    """`==== path ====` sections of a vendored concatenation."""
    out: dict[str, str] = {}
    parts = re.split(r"^==== (.+?) ====\n", text, flags=re.M)
    for i in range(1, len(parts), 2):
        out[parts[i]] = parts[i + 1]
    return out


def internal(java_name: str) -> str:
    """`javax.crypto.Cipher` -> `javax/crypto/Cipher`; a nested `Outer$Inner` is kept."""
    return java_name.replace(".", "/")


# ------------------------------------------------------------------------ sonar-cryptography

# What each sonar value factory reads from its argument: (field, decode, unit). The argument's
# Java type picks between an int and an array's length.
_FACTORIES: dict[str, tuple[str, str, str]] = {
    "KeySizeFactory": ("key_size", "c_size", "bits"),
    "SaltSizeFactory": ("salt_size", "c_size", "bytes"),
    "InitializationVectorSizeFactory": ("nonce_size", "c_size", "bytes"),
    "TagSizeFactory": ("tag_size", "c_size", "bits"),
    "MacSizeFactory": ("tag_size", "c_size", "bits"),
    "ProtocolFactory": ("tls_versions", "jca_tls_protocol", ""),
    "CipherSuiteFactory": ("cipher_suites", "jca_cipher_suites", ""),
    "CurveFactory": ("curve", "jca_curve", ""),
}
# Factories whose value has no field in the schema: kept as a note, not dropped silently.
_UNEXPRESSED = {
    "OperationModeFactory": "Cipher.init's opmode (ENCRYPT_MODE ...): an operation",
    "SeedSizeFactory": "seed length: no field",
    "PasswordSizeFactory": "password length: no field",
    "AlgorithmParameterFactory": "DSA / DH group parameter (p, q, m): not decoded",
    "BlockSizeFactory": "block size: no field",
    "BooleanFactory": "a boolean switch: no field",
}
_ACTIONS = {
    "SignatureAction.Action.SIGN": "sign",
    "SignatureAction.Action.VERIFY": "verify",
    "CipherAction.Action.WRAP": "encrypt",
}
_CONTEXT_OPERATION = {
    "DigestContext": "digest",
    "MacContext": "mac",
    "PRNGContext": "generate",
    "ProtocolContext": "config",
    "KeyContext": "keygen",
}
# An algorithm-name string: one argument, several fields -- each decoder reads what applies.
_NAME_SPECS = (
    ("algorithm", "jca_algorithm"),
    ("mode", "jca_mode"),
    ("padding", "jca_padding"),
    ("hash_algorithm", "jca_hash"),
)
_INT_TYPES = frozenset({"int", "long", "short"})
_CONSTANT = re.compile(r'static final String (\w+)\s*=\s*"([^"]*)"\s*;')


def constants(body: str) -> dict[str, str]:
    """`private static final String CIPHER_TYPE = "javax.crypto.Cipher";` -> its value."""
    return dict(_CONSTANT.findall(body))


def names_in(args: str, known: dict[str, str]) -> list[str]:
    """String literals, and identifiers that are known String constants, in order."""
    out = []
    for literal, identifier in re.findall(r'"([^"]*)"|\b([A-Z][A-Z0-9_]*)\b', args):
        if literal:
            out.append(literal)
        elif identifier in known:
            out.append(known[identifier])
    return out


def _specs_for(factory: str, fargs: str, ptype: str) -> tuple[list[dict[str, object]], str]:
    """(param specs for one argument, a note when nothing can be read)."""
    if factory == "AlgorithmFactory" and ptype == "java.lang.String":
        return [{"field": f, "decode": d} for f, d in _NAME_SPECS], ""
    if factory in _FACTORIES:
        field, decode, unit = _FACTORIES[factory]
        if field == "key_size" and "BYTE" in fargs:
            unit = "bytes"
        if field == "key_size" and "PRIME_P" in fargs:
            unit = "bits"
        if ptype.endswith("[]") and decode == "c_size":
            decode = "slice_len"
            unit = "bytes"
        elif decode == "c_size" and ptype not in _INT_TYPES:
            return [], f"{factory} on a {ptype}: not readable"
        spec: dict[str, object] = {"field": field, "decode": decode}
        if unit:
            spec["unit"] = unit
        return [spec], ""
    if factory in _UNEXPRESSED:
        return [], _UNEXPRESSED[factory]
    return [], f"unknown factory {factory}"


def convert_sonar(
    path: str, name: str, chain: str, commit: str, known: dict[str, str]
) -> RuleDict | None:
    file = path.rsplit("/", 1)[-1].removesuffix(".java")
    rule: RuleDict = {
        "id": f"pqca.jvm.{file.lower()}.{name.lower()}",
        "origin": f"cbomkit/sonar-cryptography@{commit[:7]}:{file}.{name}",
    }
    types: list[str] = []
    methods: list[str] = []
    param_types: list[str] = []
    params: list[dict[str, object]] = []
    notes: list[str] = []
    operation = ""
    for call, args in _go.calls(chain):
        if call in ("forObjectTypes", "forObjectExactTypes"):
            types = names_in(args, known)
        elif call == "forMethods":
            methods = names_in(args, known)
        elif call == "forConstructor":
            methods = ["<init>"]
        elif call == "withMethodParameter":
            found = names_in(args, known)
            param_types.append(found[0] if found else args.strip())
        elif call == "shouldBeDetectedAs":
            factory = re.match(r"new (\w+)<>\((.*)\)$", args.strip(), re.S)
            if factory is None:
                notes.append(f"unread detection {args.strip()!r}")
                continue
            fname, fargs = factory.groups()
            if not param_types:  # a detection of the call itself
                operation = _ACTIONS.get(fargs.strip(), operation)
                continue
            specs, note = _specs_for(fname, fargs, param_types[-1])
            arg = len(param_types)
            params.extend({"arg": arg, **s} for s in specs)
            if note:
                notes.append(f"argument {arg}: {note}")
        elif call == "buildForContext":
            context = re.match(r"new (\w+)\(", args)
            if context and not operation:
                operation = _CONTEXT_OPERATION.get(context.group(1), "")
    if not types or not methods:
        return None
    any_parameters = "withAnyParameters" in chain
    rule["symbols"] = sorted({f"{internal(t)}.{m}" for t in types for m in methods})
    if any(p["field"] in ("tls_versions", "cipher_suites") for p in params):
        rule["algorithm"] = "TLS"  # a JSSE setting: the call is TLS whatever it reads
    if operation:
        rule["operation"] = operation
    if not any_parameters:
        rule["arity"] = len(param_types)
    if params:
        rule["param"] = params
    if notes:
        rule["note"] = "; ".join(notes)
    return rule


def sonar_rules() -> list[RuleDict]:
    snapshot = _latest("sonar-cryptography-java-rules")
    manifest = (snapshot / "MANIFEST.toml").read_text(encoding="utf-8")
    commit = re.search(r"/zip/([0-9a-f]{40})", manifest)
    assert commit is not None
    text = (snapshot / "java-detection-rules.txt").read_text(encoding="utf-8")
    files = sections(text)
    shared = {
        k: v
        for p, b in files.items()
        if p.endswith("/TypeShortcuts.java")
        for k, v in constants(b).items()
    }
    rules = []
    for path, body in files.items():
        package = path.split("/rules/detection/", 1)[-1].split("/", 1)[0]
        if package not in _PACKAGES:
            continue
        known = shared | constants(body)
        for m in _go._STATEMENT.finditer(body):
            rule = convert_sonar(path, m.group("name"), m.group("chain"), commit.group(1), known)
            if rule is not None:
                rules.append(rule)
    return rules


# ------------------------------------------------------------------------------------- CrySL

# A CrySL argument's object name (and Java type) -> what it is. Names CrySL uses for the same
# meaning across rules; an unlisted name reads nothing.
_CRYSL_NAMES: dict[str, tuple[str, str, str]] = {
    "keysize": ("key_size", "c_size", "bits"),
    "keySize": ("key_size", "c_size", "bits"),
    "keyLength": ("key_size", "c_size", "bits"),
    "iterationCount": ("iterations", "c_size", ""),
    "iterations": ("iterations", "c_size", ""),
    "salt": ("salt_size", "slice_len", "bytes"),
    "iv": ("nonce_size", "slice_len", "bytes"),
    "tagLen": ("tag_size", "c_size", "bits"),
    "tLen": ("tag_size", "c_size", "bits"),
    "stdName": ("curve", "jca_curve", ""),
    "curveName": ("curve", "jca_curve", ""),
    "protocol": ("tls_versions", "jca_tls_protocol", ""),
}
_CRYSL_ALGORITHM_NAMES = frozenset({"algorithm", "transformation", "alg", "keyAlgorithm"})


def crysl_rules() -> list[RuleDict]:
    snapshot = _latest("crysl-rules")
    rules: list[RuleDict] = []
    for rule_set in _CRYSL_SETS:
        text = (snapshot / rule_set / "rules.crysl.txt").read_text(encoding="utf-8")
        for body in sections(text).values():
            spec = re.search(r"^SPEC\s+([\w.$]+)", body, re.M)
            if spec is None or "EVENTS" not in body:
                continue
            java_class = spec.group(1)
            short = java_class.rsplit(".", 1)[-1]
            declared = body.split("EVENTS", 1)[0]
            objects = {
                n: t for t, n in re.findall(r"^\s*([\w.$\[\]]+)\s+(\w+)\s*;", declared, re.M)
            }
            events = body.split("EVENTS", 1)[1].split("ORDER", 1)[0]
            for label, method, arglist in re.findall(
                r"^\s*(\w+)\s*:\s*(?:\w+\s*=\s*)?([\w$]+)\s*\(([^)]*)\)\s*;", events, re.M
            ):
                names = [a.strip() for a in arglist.split(",") if a.strip()]
                params: list[dict[str, object]] = []
                for position, arg_name in enumerate(names, start=1):
                    java_type = objects.get(arg_name, "")
                    if arg_name in _CRYSL_ALGORITHM_NAMES and java_type == "java.lang.String":
                        params += [
                            {"arg": position, "field": f, "decode": d} for f, d in _NAME_SPECS
                        ]
                    elif arg_name in _CRYSL_NAMES:
                        field, decode, unit = _CRYSL_NAMES[arg_name]
                        if decode == "c_size" and java_type not in _INT_TYPES:
                            continue
                        if decode == "slice_len" and not java_type.endswith("[]"):
                            continue
                        params.append(
                            {"arg": position, "field": field, "decode": decode}
                            | ({"unit": unit} if unit else {})
                        )
                if not params:
                    continue
                member = "<init>" if method == short else method
                rules.append(
                    {
                        "id": f"crysl.{rule_set.lower()}.{short.lower()}.{label.lower()}",
                        "origin": f"CrySL {rule_set}@{_crysl_commit()}:{short}.{label}",
                        "symbols": [f"{internal(java_class)}.{member}"],
                        "arity": len(names),
                        "param": params,
                    }
                )
    return rules


def _crysl_commit() -> str:
    manifest = (_latest("crysl-rules") / "MANIFEST.toml").read_text(encoding="utf-8")
    m = re.search(r"/zip/([0-9a-f]{40})", manifest)
    return m.group(1)[:7] if m else "?"


# ------------------------------------------------------------------- merge and validation


def kb_decisions() -> list[str]:
    """`owner.member` of every in-scope decision point the KB lists."""
    path = _latest("qs-knowledge-base-managed") / "Java" / "java_calls.csv"
    out: set[str] = set()
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["library"] in _IN_SCOPE and row["role"] == "decision_point":
                member = "<init>" if row["kind"] == "CONSTRUCTOR" else row["member"]
                out.add(f"{internal(row['class'])}.{member}")
    return sorted(out)


def render_api(decisions: list[str]) -> str:
    return "\n".join(
        [
            '"""JVM crypto API decision points -- GENERATED, do not edit.',
            "",
            "Written by scripts/generate_jvm_param_rules.py.",
            "From vendor/qs-knowledge-base-managed (dossier 0023): the calls that choose an",
            "algorithm or parameter, for the libraries in scope:",
            f"{', '.join(_IN_SCOPE)}.",
            'A call to one that no rule reads is reported as unclassified."""',
            "",
            "from __future__ import annotations",
            "",
            "JVM_DECISIONS: frozenset[str] = frozenset(",
            "    {",
            *(f'        "{name}",' for name in decisions),
            "    }",
            ")",
            "",
        ]
    )


def kb_signatures() -> dict[str, set[int]]:
    """`owner.member` -> the parameter counts its overloads have, from the KB's Java rows."""
    path = _latest("qs-knowledge-base-managed") / "Java" / "java_calls.csv"
    out: dict[str, set[int]] = {}
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            member = "<init>" if row["kind"] == "CONSTRUCTOR" else row["member"]
            types = [t for t in row["parameter_types"].split(";") if t]
            out.setdefault(f"{internal(row['class'])}.{member}", set()).add(len(types))
    return out


def merge(sonar: list[RuleDict], crysl: list[RuleDict]) -> tuple[list[RuleDict], list[str]]:
    """sonar's rules, then CrySL's readings of (symbol, arity, argument) sonar does not read --
    as extensions of the sonar rule for the same call shape where there is one."""
    read: dict[tuple[str, int], set[int]] = {}
    shape: dict[tuple[str, int], str] = {}
    for rule in sonar:
        for symbol in rule["symbols"]:  # type: ignore[attr-defined]
            key = (str(symbol), int(rule.get("arity", -1)))  # type: ignore[call-overload]
            read.setdefault(key, set()).update(int(p["arg"]) for p in rule.get("param", []))  # type: ignore[attr-defined]
            shape.setdefault(key, str(rule["id"]))
    out = list(sonar)
    report = []
    seen: set[tuple[str, int, int, str]] = set()
    for rule in crysl:
        (symbol,) = rule["symbols"]  # type: ignore[misc]
        key = (str(symbol), int(rule["arity"]))  # type: ignore[call-overload]
        fresh = [
            p for p in rule["param"]  # type: ignore[attr-defined]
            if int(p["arg"]) not in read.get(key, set())
            and (key[0], key[1], int(p["arg"]), str(p["field"])) not in seen
        ]  # fmt: skip
        if not fresh:
            continue
        seen.update((key[0], key[1], int(p["arg"]), str(p["field"])) for p in fresh)
        if key in shape:
            out.append(
                {"id": rule["id"], "origin": rule["origin"], "extends": shape[key], "param": fresh}
            )
            report.append(f"crysl extends {shape[key]}: {[p['field'] for p in fresh]}")
        else:
            out.append(rule | {"param": fresh})
            report.append(f"crysl adds {symbol}/{key[1]}: {[p['field'] for p in fresh]}")
    return out, report


def validate(rules: list[RuleDict], signatures: dict[str, set[int]]) -> list[str]:
    """A rule whose overload the KB's listing contradicts (the method is listed, with other
    parameter counts) or that reads past its own arity is a mistake: returned. A method the KB
    does not list at all is not contradicted -- the rule is kept, noted as unverified."""
    problems = []
    for rule in rules:
        if "extends" in rule:
            continue
        arity = int(rule.get("arity", -1))  # type: ignore[call-overload]
        unverified = []
        for symbol in rule["symbols"]:  # type: ignore[attr-defined]
            counts = signatures.get(str(symbol))
            if counts is None:
                unverified.append(str(symbol))
            elif arity >= 0 and arity not in counts:
                problems.append(
                    f"{rule['id']}: {symbol} has {sorted(counts)} parameters, not {arity}"
                )
        for p in rule.get("param", []):  # type: ignore[attr-defined]
            if arity >= 0 and int(p["arg"]) > arity:
                problems.append(f"{rule['id']}: reads argument {p['arg']} of {arity}")
        if unverified:
            note = f"not in the KB's API listing: {', '.join(unverified)}"
            rule["note"] = "; ".join(n for n in (str(rule.get("note", "")), note) if n)
    return problems


HEADER = """# GENERATED by scripts/generate_jvm_param_rules.py (dossier 0023). Do not edit:
# override in jvm_rules.toml with `extends` / `replaces`.
#
# From cbomkit/sonar-cryptography's Java rules (Apache-2.0) and, for the arguments they do not
# read, CrySL's JCA rules (EPL-2.0). Symbols are JVM internal names plus the method (`<init>`:
# a constructor); `arity` is the overload's parameter count, `arg` counts them from 1."""


def build() -> tuple[str, list[str], list[str]]:
    """(the rule file, what CrySL added, the rules left out and why). A rule the KB's API listing
    contradicts (an overload that does not exist) is an upstream mistake: left out, and named in
    the file's header so it stays visible."""
    sonar = sonar_rules()
    signatures = kb_signatures()
    rejected = validate(sonar, signatures)
    bad = {line.split(":", 1)[0] for line in rejected}
    rules, report = merge([r for r in sonar if r["id"] not in bad], crysl_rules())
    rejected += validate([r for r in rules if str(r["id"]).startswith("crysl.")], signatures)
    bad |= {line.split(":", 1)[0] for line in rejected}
    kept = [r for r in rules if r["id"] not in bad and r.get("extends") not in bad]
    header = HEADER + "".join(f"\n# left out: {line}" for line in rejected)
    return _go.emit(kept, header), report, rejected


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text, report, rejected = build()
    outputs = ((OUTPUT, text), (API_OUTPUT, render_api(kb_decisions())))
    if args.check:
        stale = [p for p, body in outputs if not p.is_file() or p.read_text("utf-8") != body]
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, body in outputs:
        path.write_text(body, encoding="utf-8", newline="\n")
    print(
        f"wrote {OUTPUT.name}: {text.count('[[rule]]')} rules; {len(report)} from CrySL; "
        f"{len(rejected)} left out"
    )
    for line in rejected:
        print(f"  left out: {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
