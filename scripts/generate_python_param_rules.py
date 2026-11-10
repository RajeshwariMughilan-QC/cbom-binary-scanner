"""Generate the Python call-site parameter rules (dossier 0024).

Inputs (vendored, pinned):
  vendor/qs-knowledge-base-python/<date>/Python/<lib>_crypto_api_spec.csv   the user's KB: every
      decision point of 20 libraries (paramiko and jwcrypto left out, decision 1) with the
      signature it was read from (`raw_sources/<version>/...:line name(param, ...)`) and an
      algorithm hint; `python_constants.csv`: dotted constants -> what they stand for.
  vendor/sonar-cryptography-python-rules/<date>/python-detection-rules.txt   cbomkit /
      sonar-cryptography's Python (pyca/cryptography) detection rules, Apache-2.0.

Outputs (src/cbom_binary_scanner/_internal/params/):
  python_rules_kb.toml      one rule per KB decision point: the algorithm hint, and each
      signature parameter whose *name* says what it is (`key_size`, `curve`, `iterations`,
      `salt` ...; the table `_NAMES` below), by position and by keyword.
  python_rules_pqca.toml    sonar's rules: the arguments it reads, by position, with the keyword
      the KB's signature gives that position.
  python_api_generated.py   PYTHON_DECISIONS (the coverage denominator and the unclassified-call
      list) and PYTHON_CONSTANTS (the py_symbol table).
Hand-written additions and corrections: params/python_rules.toml (`extends` / `replaces`).

    python scripts/generate_python_param_rules.py           # write
    python scripts/generate_python_param_rules.py --check   # exit 1 if stale or a rule is invalid
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
PARAMS = ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params"
KB_OUTPUT = PARAMS / "python_rules_kb.toml"
PQCA_OUTPUT = PARAMS / "python_rules_pqca.toml"
API_OUTPUT = PARAMS / "python_api_generated.py"
EXCLUDED = ("paramiko", "jwcrypto")  # LGPL (decision 1): never read


def _load(name: str, path: Path) -> object:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# The Go generator's DSL tokenizer and TOML writer; the JVM one's section / constant readers.
_go = _load("generate_go_param_rules", ROOT / "scripts" / "generate_go_param_rules.py")
_jvm = _load("generate_jvm_param_rules", ROOT / "scripts" / "generate_jvm_param_rules.py")

RuleDict = dict[str, object]

_HASH_HINTS = re.compile(r"^(SHA|MD[245]|BLAKE2|RIPEMD|SM3|SHAKE|Keccak)", re.I)
_MODE_HINTS = frozenset({"CBC", "CTR", "ECB", "GCM", "XTS", "CFB", "CFB8", "OFB"})
_CURVE_HINTS = frozenset({"P-192", "P-224", "P-256", "P-384", "P-521", "secp256k1"})
_KEYED = re.compile(
    r"^(AES|ChaCha20|Salsa20|SM4|RC4|RC2|CAST5|IDEA|SEED|Blowfish|Camellia|3DES|DES|"
    r"XSalsa20|XChaCha20)",  # a cipher's key length is its key size; a MAC key's is not
    re.I,
)

# A signature parameter's name -> (field, decoder, unit). Read for every rule, except names whose
# meaning depends on the function (below). A name not listed reads nothing.
_NAMES: dict[str, tuple[str, str, str]] = {
    "key_size": ("key_size", "py_int", "bits"),
    "bits": ("key_size", "py_int", "bits"),
    "nbits": ("key_size", "py_int", "bits"),
    "bit_length": ("key_size", "py_int", "bits"),
    "curve": ("curve", "py_curve", ""),
    "mode": ("mode", "py_mode", ""),
    "salt": ("salt_size", "py_len", "bytes"),
    "salt_len": ("salt_size", "py_int", "bytes"),
    "salt_length": ("salt_size", "py_int", "bytes"),
    "iterations": ("iterations", "py_int", ""),
    "count": ("iterations", "py_int", ""),
    "rounds": ("iterations", "py_int", ""),
    "cost": ("iterations", "py_int", ""),
    "time_cost": ("iterations", "py_int", ""),
    "opslimit": ("iterations", "py_int", ""),
    "iter": ("iterations", "py_int", ""),
    "memory_cost": ("memory_cost", "py_int", ""),
    "memlimit": ("memory_cost", "py_int", ""),
    "parallelism": ("parallelism", "py_int", ""),
    "lanes": ("parallelism", "py_int", ""),
    "length": ("output_size", "py_int", "bytes"),
    "dklen": ("output_size", "py_int", "bytes"),
    "dkLen": ("output_size", "py_int", "bytes"),
    "key_len": ("output_size", "py_int", "bytes"),
    "keylen": ("output_size", "py_int", "bytes"),
    "hash_len": ("output_size", "py_int", "bytes"),
    "desired_key_bytes": ("output_size", "py_int", "bytes"),
    "outlen": ("output_size", "py_int", "bytes"),
    "subkey_len": ("output_size", "py_int", "bytes"),
    "digest_size": ("output_size", "py_int", "bytes"),
    "digest_bytes": ("output_size", "py_int", "bytes"),
    "digest_bits": ("output_size", "py_int", "bits"),
    "nonce": ("nonce_size", "py_len", "bytes"),
    "iv": ("nonce_size", "py_len", "bytes"),
    "IV": ("nonce_size", "py_len", "bytes"),
    "initialization_vector": ("nonce_size", "py_len", "bytes"),
    "tag_length": ("tag_size", "py_int", "bytes"),
    "min_tag_length": ("tag_size", "py_int", "bytes"),
    "mac_len": ("tag_size", "py_int", "bytes"),
    "hash_name": ("hash_algorithm", "py_hash", ""),
    "digestmod": ("hash_algorithm", "py_hash", ""),
    "hashAlgo": ("hash_algorithm", "py_hash", ""),
    "hashmod": ("hash_algorithm", "py_hash", ""),
    "hmac_hash_module": ("hash_algorithm", "py_hash", ""),
    "hashfunc": ("hash_algorithm", "py_hash", ""),
    "algo": ("hash_algorithm", "py_hash", ""),
    "name": ("algorithm", "py_hash", ""),  # hashlib.new(name)
    "alg_name": ("algorithm", "oqs_mechanism", ""),
    "protocol": ("tls_versions", "py_tls", ""),
    "method": ("tls_versions", "py_tls", ""),
    "version": ("tls_versions", "py_tls", ""),
    "cipherlist": ("cipher_suites", "openssl_cipher_list", ""),
    "cipher_list": ("cipher_suites", "openssl_cipher_list", ""),
    "ciphersuites": ("cipher_suites", "openssl_cipher_list", ""),
    "key_algorithm": ("algorithm", "py_symbol", ""),
    "type": ("algorithm", "py_symbol", ""),
    "key_template": ("algorithm", "py_symbol", ""),
}
_SCRYPT_NAMES = {
    "n": ("iterations", "py_int", ""),
    "N": ("iterations", "py_int", ""),
    "r": ("memory_cost", "py_int", ""),
    "p": ("parallelism", "py_int", ""),
}


def _latest(source: str) -> Path:
    return sorted(p for p in (VENDOR / source).iterdir() if p.is_dir())[-1]


def signature(reason: str) -> list[tuple[str, bool]] | None:
    """`...base.py:78 class Cipher(self, algorithm, mode, backend)` -> [("algorithm", False),
    ("mode", False), ("backend", False)]; keyword-only parameters (after `*`) flagged True.
    None when the row states no signature (a re-export)."""
    text = re.sub(r"^\S+:\d+\s+", "", reason.strip())
    match = re.match(r"(?:class\s+)?[\w.]+\s*\(([^()]*)\)", text)
    if match is None:
        return [] if re.match(r"(?:class\s+)?[\w.]+$", text) else None
    out: list[tuple[str, bool]] = []
    keyword_only = False
    for raw in match.group(1).split(","):
        name = raw.strip().split("=")[0].strip()
        if not name or name in ("self", "cls"):
            continue
        if name == "*":
            keyword_only = True
            continue
        if name.startswith("*"):
            keyword_only = True
            continue
        out.append((name.lstrip("_"), keyword_only))
    return out


def _operation(row: dict[str, str]) -> str:
    name = row["function_name"].rsplit(".", 1)[-1]
    hint = row["algorithm_hint"]
    category = row["category"]
    if category == "kdf":
        return "derive"
    if category == "tls":
        return "config"
    if category == "keygen" or name in ("generate", "generate_private_key", "newkeys", "gen_key"):
        return "keygen"
    if category == "jwt":
        return "sign" if name in ("encode", "sign", "serialize_compact") else ""
    if _HASH_HINTS.match(hint):
        return "digest"
    if hint.startswith(("HMAC", "CMAC", "Poly1305")):
        return "mac"
    return ""


def _spec(name: str, row: dict[str, str]) -> tuple[str, str, str] | None:
    hint = row["algorithm_hint"]
    function = row["function_name"]
    if ("scrypt" in hint.lower() or "scrypt" in function.lower()) and name in _SCRYPT_NAMES:
        return _SCRYPT_NAMES[name]
    if name == "key":
        return ("key_size", "py_len", "bytes") if _KEYED.match(hint) else None
    if name == "algorithm":
        if function.endswith("ciphers.Cipher") or row["category"] == "jwt":
            return ("algorithm", "jose_alg" if row["category"] == "jwt" else "py_object", "")
        return ("hash_algorithm", "py_hash", "")
    if name == "algorithms":
        return ("algorithm", "jose_alg", "") if row["category"] == "jwt" else None
    if name == "size" and row["category"] == "kdf":
        return ("output_size", "py_int", "bytes")
    return _NAMES.get(name)


def kb_rows() -> list[dict[str, str]]:
    snapshot = _latest("qs-knowledge-base-python") / "Python"
    rows: list[dict[str, str]] = []
    for path in sorted(snapshot.glob("*_crypto_api_spec.csv")):
        if path.name.startswith(EXCLUDED):
            continue
        with path.open(encoding="utf-8", newline="") as handle:
            rows.extend(csv.DictReader(handle))
    return rows


def _rule_id(prefix: str, function: str) -> str:
    return f"{prefix}.{re.sub(r'[^A-Za-z0-9]+', '_', function).strip('_')}"


def kb_rules(rows: list[dict[str, str]]) -> tuple[list[RuleDict], list[str]]:
    rules: list[RuleDict] = []
    problems: list[str] = []
    seen: set[str] = set()
    for row in rows:
        if row["role"] != "decision_point":
            continue
        function = row["function_name"]
        if function in seen:
            continue
        seen.add(function)
        hint = row["algorithm_hint"]
        rule: RuleDict = {
            "id": _rule_id("kb.py", function),
            "origin": f"qs-knowledge-base:Python/{row['library']}",
            "symbols": [function],
        }
        if hint in _MODE_HINTS:
            rule["implies"] = {"mode": hint}  # a mode object: not an algorithm by itself
        elif hint:
            rule["algorithm"] = hint
            if hint in _CURVE_HINTS:
                rule["implies"] = {"curve": hint}
        operation = _operation(row)
        if operation:
            rule["operation"] = operation
        params = signature(row["reason"])
        if params is None:
            problems.append(f"{function}: no signature in the KB row (re-export)")
            params = []
        specs = []
        position = 0
        for name, keyword_only in params:
            position += 0 if keyword_only else 1
            spec = _spec(name, row)
            if spec is None:
                continue
            field, decode, unit = spec
            entry: dict[str, object] = {
                "arg": -1 if keyword_only else position,
                "keyword": name,
                "field": field,
                "decode": decode,
            }
            if unit:
                entry["unit"] = unit
            specs.append(entry)
        if specs:
            rule["param"] = specs
            # A TLS setting with no algorithm hint (`SSLContext(protocol)`, `set_ciphers`,
            # pyOpenSSL `set_min_proto_version`): the call configures TLS. Without a name the
            # values read would belong to no asset in the inventory.
            if "algorithm" not in rule and {s["field"] for s in specs} <= _TLS_FIELDS:
                rule["algorithm"] = "TLS"
        rules.append(rule)
    return rules, problems


_TLS_FIELDS = {"tls_versions", "cipher_suites", "tls_groups"}


# ------------------------------------------------------------------------ sonar-cryptography

_SONAR_FACTORIES: dict[str, tuple[str, str]] = {
    "ModeFactory": ("mode", "py_mode"),
    "CurveFactory": ("curve", "py_curve"),
}


def _sonar_spec(factory: str, fargs: str, ptype: str) -> tuple[str, str, str] | None:
    if factory == "AlgorithmFactory":
        if ptype.startswith("cryptography.hazmat.primitives.hashes"):
            return ("hash_algorithm", "py_hash", "")
        if ptype.startswith("cryptography.hazmat.primitives.ciphers"):
            return ("algorithm", "py_object", "")
        return None
    if factory == "KeySizeFactory":
        unit = "bytes" if "BYTE" in fargs else "bits"
        return ("key_size", "py_int" if ptype == "int" else "py_len", unit)
    if factory == "AlgorithmParameterFactory" and "ITERATIONS" in fargs:
        return ("iterations", "py_int", "")
    if factory in _SONAR_FACTORIES:
        field, decode = _SONAR_FACTORIES[factory]
        return (field, decode, "")
    return None


def sonar_rules(signatures: dict[str, list[tuple[str, bool]]]) -> list[RuleDict]:
    snapshot = _latest("sonar-cryptography-python-rules")
    manifest = (snapshot / "MANIFEST.toml").read_text(encoding="utf-8")
    commit = re.search(r"/zip/([0-9a-f]{40})", manifest)
    assert commit is not None
    text = (snapshot / "python-detection-rules.txt").read_text(encoding="utf-8")
    rules: list[RuleDict] = []
    for path, body in _jvm.sections(text).items():  # type: ignore[attr-defined]
        known = _jvm.constants(body)  # type: ignore[attr-defined]
        file = path.rsplit("/", 1)[-1].removesuffix(".java")
        for m in _go._STATEMENT.finditer(body):  # type: ignore[attr-defined]
            rule = _convert_sonar(file, m.group("name"), m.group("chain"), known, signatures)
            if rule is not None:
                rule["origin"] = (
                    f"cbomkit/sonar-cryptography@{commit.group(1)[:7]}:{rule['origin']}"
                )
                rules.append(rule)
    return rules


def _convert_sonar(
    file: str,
    name: str,
    chain: str,
    known: dict[str, str],
    signatures: dict[str, list[tuple[str, bool]]],
) -> RuleDict | None:
    types: list[str] = []
    methods: list[str] = []
    param_types: list[str] = []
    params: list[tuple[int, tuple[str, str, str]]] = []
    operation = ""
    for call, args in _go.calls(chain):  # type: ignore[attr-defined]
        if call == "forObjectTypes":
            types = _jvm.names_in(args, known)  # type: ignore[attr-defined]
        elif call == "forMethods":
            methods = _jvm.names_in(args, known)  # type: ignore[attr-defined]
        elif call == "withMethodParameter":
            found = _jvm.names_in(args, known)  # type: ignore[attr-defined]
            param_types.append(found[0] if found else args.strip())
        elif call == "shouldBeDetectedAs":
            factory = re.match(r"new (\w+)<>\((.*)\)$", args.strip(), re.S)
            if factory is None:
                continue
            fname, fargs = factory.groups()
            if not param_types:
                operation = _go._ACTIONS.get(fargs.strip(), operation)  # type: ignore[attr-defined]
                if "GENERATION" in fargs:
                    operation = "keygen"
                continue
            spec = _sonar_spec(fname, fargs, param_types[-1])
            if spec is not None:
                params.append((len(param_types), spec))
        elif call == "asChildOfParameterWithId":
            # The detection belongs to the object passed at that earlier argument (sonar's tree
            # of findings), not to this call: its value is still read here, by position.
            continue
    if not types or not methods or (not params and not operation):
        return None
    symbols = sorted({f"{t}.{m}" for t in types for m in methods if t and "*" not in t})
    if not symbols:
        return None
    rule: RuleDict = {
        "id": f"pqca.py.{file.lower()}.{name.lower()}",
        "origin": f"{file}.{name}",
        "symbols": symbols,
    }
    if operation:
        rule["operation"] = operation
    specs = []
    for arg, (field, decode, unit) in params:
        entry: dict[str, object] = {"arg": arg, "field": field, "decode": decode}
        names = next((signatures[s] for s in symbols if s in signatures), None)
        positional = [n for n, keyword_only in names or [] if not keyword_only]
        if 0 < arg <= len(positional):
            entry["keyword"] = positional[arg - 1]
        if unit:
            entry["unit"] = unit
        specs.append(entry)
    if specs:
        rule["param"] = specs
    return rule


# -------------------------------------------------------------------------------- outputs


def constants() -> dict[str, str]:
    path = _latest("qs-knowledge-base-python") / "Python" / "python_constants.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        return {
            r["constant"]: r["stands_for"]
            for r in csv.DictReader(handle)
            if not r["reason"].startswith(EXCLUDED)
        }


def render_api(decisions: list[str], table: dict[str, str]) -> str:
    lines = [
        "# ruff: noqa: E501 -- generated: dotted names are kept whole",
        '"""Python crypto API decision points and constants -- GENERATED, do not edit.',
        "",
        "Written by scripts/generate_python_param_rules.py from vendor/qs-knowledge-base-python",
        "(dossier 0024): the calls that choose an algorithm or parameter (paramiko and jwcrypto",
        "left out), and the dotted constants the py_symbol decoder reads, as code spells them.",
        'A call to a decision point that no rule reads is reported as unclassified."""',
        "",
        "from __future__ import annotations",
        "",
        "PYTHON_DECISIONS: frozenset[str] = frozenset(",
        "    {",
    ]
    lines += [f'        "{d}",' for d in sorted(set(decisions))]
    lines += ["    }", ")", "", "PYTHON_CONSTANTS: dict[str, str] = {"]
    lines += [f'    "{k}": "{v}",' for k, v in sorted(table.items())]
    lines += ["}", ""]
    return "\n".join(lines)


def _ruff(source: str, name: Path) -> str:
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, our own interpreter
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(name), "-"],
            input=source.encode("utf-8"),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return source
    return done.stdout.decode("utf-8").replace("\r\n", "\n")


def generate() -> tuple[dict[Path, str], list[str]]:
    rows = kb_rows()
    rules, problems = kb_rules(rows)
    signatures = {
        r["function_name"]: sig for r in rows if (sig := signature(r["reason"])) is not None
    }
    pqca = sonar_rules(signatures)
    decisions = [r["function_name"] for r in rows if r["role"] == "decision_point"]
    kb_header = (
        "# GENERATED by scripts/generate_python_param_rules.py from the knowledge base's Python\n"
        "# decision points (vendor/qs-knowledge-base-python; paramiko / jwcrypto left out).\n"
        "# Do not edit: override in python_rules.toml (`extends` / `replaces`)."
    )
    pqca_header = (
        "# GENERATED by scripts/generate_python_param_rules.py from cbomkit/sonar-cryptography's\n"
        "# Python detection rules (vendor/sonar-cryptography-python-rules, Apache-2.0).\n"
        "# Do not edit: override in python_rules.toml (`extends` / `replaces`)."
    )
    outputs = {
        KB_OUTPUT: _go.emit(rules, kb_header),  # type: ignore[attr-defined]
        PQCA_OUTPUT: _go.emit(pqca, pqca_header),  # type: ignore[attr-defined]
        API_OUTPUT: _ruff(render_api(decisions, constants()), API_OUTPUT),
    }
    return outputs, problems


def _validate() -> list[str]:
    """Every generated rule must load against the schema (unknown field / decoder / id)."""
    sys.path.insert(0, str(ROOT / "src"))
    from cbom_binary_scanner._internal.params import rules as loader

    loader.load_rules.cache_clear()
    try:
        loader.load_rules("python")
    except loader.RuleError as exc:
        return [str(exc)]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    outputs, problems = generate()
    stale = [p for p, body in outputs.items() if not p.exists() or p.read_text("utf-8") != body]
    if args.check:
        for path in stale:
            print(f"{path.name} is stale; run scripts/generate_python_param_rules.py")
        errors = _validate()
        for error in errors:
            print(error, file=sys.stderr)
        return 1 if stale or errors else 0
    for path, body in outputs.items():
        path.write_bytes(body.encode("utf-8"))
        print(f"wrote {path}")
    for problem in problems:
        print(f"note: {problem}")
    errors = _validate()
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
