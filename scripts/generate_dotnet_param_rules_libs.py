"""Generate .NET call-site rules for NSec, libsodium-core (Sodium.Core) and
Microsoft.IdentityModel.Tokens from their own sources (dossier 0033 part B4).

Inputs (vendored, pinned): vendor/<library>-sources/<date>/<tag>/sources.cs -- each release's C#
files the rules read, with the licence beside them (MIT).
Output: src/cbom_binary_scanner/_internal/params/dotnet_rules_libs.toml

Nothing here names an algorithm by hand:

- **libsodium bindings** (NSec, Sodium.Core). What a binding member is follows from the libsodium
  functions its code calls, read through this scanner's own libsodium rules
  (params/c_rules_libsodium.toml, generated from libsodium's headers): `Aes256Gcm` calls
  `crypto_aead_aes256gcm_encrypt`, so `AeadAlgorithm.Aes256Gcm` is AES-256-GCM. Functions a
  class shares with its sibling classes are set aside first (`Ed25519ph` also calls Ed25519's
  key functions); exactly one algorithm, or no rule.
- **NSec algorithm properties** (`AeadAlgorithm.Aes256Gcm` compiles to a call of
  `get_Aes256Gcm`): the class the property makes, and the sizes it passes that class's
  constructor, by the constructor's own parameter names (`new Sha512(256 / 8)`: `hashSize`).
- **Sodium.Core's PasswordHash strengths**: the enum's members in order, the `switch` that maps
  each to its `*_OPSLIMIT_*` / `*_MEMLIMIT_*` constants, and what those mean from the libsodium
  call they are passed to (`crypto_pwhash_str(..., opsLimit, memLimit)`: the libsodium rule's
  iterations and memory in bytes). One rule per enum value, applying only when the argument is
  that value; explicit `(long opsLimit, int memLimit)` overloads are read as arguments.
- **IdentityModel**: `SigningCredentials` / `EncryptingCredentials` constructors' `algorithm` /
  `alg` parameter (`<param name="algorithm">` in the XML docs): a JOSE name ("RS256") or an
  XML-DSig URI, decoded as the JVM and Python rules decode them.

Every value must agree across the vendored releases, or the build stops.

    python scripts/generate_dotnet_param_rules_libs.py           # write
    python scripts/generate_dotnet_param_rules_libs.py --check   # exit 1 if stale
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_jvm_param_rules_libs import _body, _call_args, _literal, _masked, render

from cbom_binary_scanner._internal.params.decode import decode as run_decoder
from cbom_binary_scanner._internal.params.rules import load_rules

ROOT = base.ROOT
OUT = base.PARAMS / "dotnet_rules_libs.toml"

_MODS = r"(?:(?:public|internal|protected|private|static|unsafe|override|virtual|sealed|abstract|new|extern|partial|readonly)\s+)"  # noqa: E501


@dataclass(frozen=True)
class Member:
    cls: str  # `NSec/Cryptography/AeadAlgorithm`
    name: str  # method name, `get_<Property>`, or `<ctor>`
    params: tuple[tuple[str, str], ...]
    public: bool
    static: bool
    body: str
    initializer: str = ""  # a constructor's `: this(...)` / `: base(...)` arguments


@dataclass
class Source:
    files: dict[str, str]  # class -> its file's text
    members: list[Member]
    consts: dict[str, dict[str, str]]  # class -> const name -> initializer
    enums: dict[str, dict[str, int]]  # enum simple name -> member -> value


def _params(text: str) -> tuple[tuple[str, str], ...]:
    out = []
    for part in _split_top(text):
        p = re.sub(r"^\s*\[[^\]]*\]\s*", "", part)  # a leading attribute, not `byte[]`
        p = re.sub(r"\b(?:in|ref|out|params|this|scoped|readonly)\s+", "", p).split("=")[0].strip()
        if p:
            type_name, _, name = p.rpartition(" ")
            out.append((type_name.strip(), name.strip()))
    return tuple(out)


def _split_top(text: str) -> list[str]:
    depth, part, out = 0, "", []
    for ch in text:
        depth += ch in "(<["
        depth -= ch in ")>]"
        if ch == "," and depth == 0:
            out.append(part)
            part = ""
        else:
            part += ch
    return [*out, part] if part.strip() else out


def read_sources(sources: str) -> Source:
    files: dict[str, str] = {}
    members: list[Member] = []
    consts: dict[str, dict[str, str]] = {}
    enums: dict[str, dict[str, int]] = {}
    for text in re.split(r"^==== \S+ ====\n", sources, flags=re.M)[1:]:
        masked = _masked(text)
        ns = re.search(r"^\s*namespace\s+([\w.]+)", masked, re.M)
        package = ns.group(1).replace(".", "/") if ns else ""
        spans = []
        for d in re.finditer(r"\b(?:class|struct|record)\s+(\w+)[^;{]*\{", masked):
            start = d.end() - 1
            spans.append((start, start + len(_body(masked, start)), d.group(1)))
        for e in re.finditer(r"\benum\s+(\w+)[^{]*\{([^}]*)\}", masked):
            value, table = -1, {}
            for item in e.group(2).split(","):
                m = re.match(r"\s*(\w+)\s*(?:=\s*(\d+))?\s*$", item)
                if m:
                    value = int(m.group(2)) if m.group(2) else value + 1
                    table[m.group(1)] = value
            enums[e.group(1)] = table

        def owner(at: int, spans: list[tuple[int, int, str]] = spans) -> str | None:
            inside = [s for s in spans if s[0] < at < s[1]]
            return min(inside, key=lambda s: s[1] - s[0])[2] if inside else None

        for start, _, name in spans:
            files.setdefault(f"{package}/{name}", "")
            files[f"{package}/{name}"] += text[start : start + len(_body(masked, start))]
        for c in re.finditer(r"\bconst\s+\w+\s+(\w+)\s*=\s*([^;]+);", masked):
            cls = owner(c.start())
            if cls:
                consts.setdefault(f"{package}/{cls}", {})[c.group(1)] = text[c.start(2) : c.end(2)]
        method = re.compile(
            rf"(?P<mods>{_MODS}+)(?P<ret>[\w<>\[\],.?]+(?:\s*\?)?)\s+(?P<name>\w+)\s*"
            r"\((?P<params>[^)]*)\)\s*(?:where[^{=;]*)?(?P<open>\{|=>)"
        )
        ctor = re.compile(
            rf"(?P<mods>{_MODS}+)(?P<name>\w+)\s*\((?P<params>[^)]*)\)\s*"
            r"(?::\s*(?:this|base)\s*\((?P<init>(?:[^()]|\([^()]*\))*)\))?\s*\{"
        )
        prop = re.compile(
            rf"(?P<mods>{_MODS}+)(?P<type>[\w<>.?]+)\s+(?P<name>\w+)\s*(?P<open>\{{|=>)"
        )
        for regex, kind in ((method, "method"), (ctor, "ctor"), (prop, "prop")):
            for m in regex.finditer(masked):
                cls = owner(m.start("name"))
                if cls is None:
                    continue
                mods = m.group("mods")
                if kind == "ctor" and m.group("name") != cls:
                    continue
                if kind == "method" and m.group("name") == cls:
                    continue
                at = m.end() - 1
                body = (
                    text[at : at + len(_body(masked, at))]
                    if masked[at] == "{"
                    else text[at : masked.find(";", at) + 1]
                )
                name = {"ctor": "<ctor>", "prop": f"get_{m.group('name')}"}.get(
                    kind, m.group("name")
                )
                if kind == "prop" and masked[at] == "{" and not re.search(r"\bget\b", body):
                    continue
                members.append(Member(
                    f"{package}/{cls}", name,
                    _params(m.group("params")) if kind != "prop" else (),
                    "public" in mods, "static" in mods, body,
                    m.groupdict().get("init") or "",
                ))  # fmt: skip
    return Source(files, members, consts, enums)


# --------------------------------------------------------------------------- libsodium


@dataclass(frozen=True)
class Sodium:
    algorithm: dict[str, set[str]]  # function -> algorithms its rules name
    implies: dict[str, dict[str, str]]  # function -> fields its rules imply
    units: dict[str, dict[str, str]]  # function -> those fields' units
    operation: dict[str, set[str]]
    params: dict[str, dict[int, list[tuple[str, str, str]]]]  # function -> arg -> meanings


def _sodium() -> Sodium:
    algorithm: dict[str, set[str]] = {}
    implies: dict[str, dict[str, str]] = {}
    units: dict[str, dict[str, str]] = {}
    operation: dict[str, set[str]] = {}
    params: dict[str, dict[int, list[tuple[str, str, str]]]] = {}
    for r in load_rules("c").rules:
        # The unscoped rules: a binding does not say which libsodium release it runs against
        # (crypto_pwhash_str is Argon2i before 1.0.15, Argon2id after: unscoped, "Argon2").
        if not r.id.startswith(("sodium.", "argon2.")) or r.library_abi:
            continue
        for s in r.symbols:
            if r.algorithm:
                algorithm.setdefault(s, set()).add(r.algorithm)
            if r.operation:
                operation.setdefault(s, set()).add(r.operation)
            implies.setdefault(s, {}).update(dict(r.implies))
            units.setdefault(s, {}).update(dict(r.implies_units))
            for p in r.params:
                params.setdefault(s, {}).setdefault(p.arg, []).append((p.field, p.unit, p.decode))
    return Sodium(algorithm, implies, units, operation, params)


_CALL = re.compile(r"\b(crypto_\w+)\s*\(")


def _algorithm(own: set[str], others: set[str], sodium: Sodium) -> tuple[str, str] | None:
    """(algorithm, operation) of a binding whose code calls `own`: from the functions its
    siblings do not call, else all of them; exactly one algorithm, or None."""
    found = _chosen(own, others, sodium)
    if found is None:
        return None
    functions, name = found
    ops = {o for f in functions for o in sodium.operation.get(f, ())}
    return name, (next(iter(ops)) if len(ops) == 1 else "")


def _chosen(own: set[str], others: set[str], sodium: Sodium) -> tuple[set[str], str] | None:
    for functions in (own - others, own):
        names = {a for f in functions for a in sodium.algorithm.get(f, ())}
        if len(names) == 1:
            return functions, next(iter(names))
    return None


def _implied(
    own: set[str], others: set[str], sodium: Sodium
) -> tuple[dict[str, str], dict[str, str]]:
    """The fields the libsodium rules of the chosen functions imply, where every function that
    implies a field agrees on it (`crypto_auth_hmacsha256_*`: SHA-256)."""
    found = _chosen(own, others, sodium)
    if found is None:
        return {}, {}
    values: dict[str, set[str]] = {}
    units: dict[str, str] = {}
    for f in found[0]:
        for field, value in sodium.implies.get(f, {}).items():
            values.setdefault(field, set()).add(value)
            if field in sodium.units.get(f, {}):
                units[field] = sodium.units[f][field]
    implies = {k: next(iter(v)) for k, v in values.items() if len(v) == 1}
    return implies, {k: u for k, u in units.items() if k in implies}


# --------------------------------------------------------------------------- NSec

_SIZE_PARAMS = {  # a constructor parameter's own name -> (field, unit, bytes -> unit factor)
    "hashSize": ("output_size", "bytes", 1),
    "macSize": ("tag_size", "bytes", 1),
    "keySize": ("key_size", "bits", 8),
}


def _nsec(releases: dict[str, Source], sodium: Sodium) -> list[dict[str, Any]]:
    per: dict[str, dict[str, dict[str, Any]]] = {}  # symbol -> release -> rule
    for release, src in releases.items():
        owners = [c for c in src.files if re.fullmatch(r"NSec/Cryptography/\w+Algorithm2?", c)]
        made: dict[str, str] = {}  # getter / factory symbol -> class it returns
        for m in src.members:
            if m.cls in owners and m.static and m.public:
                new = re.search(r"\bnew\s+(\w+)\s*\(", m.body)
                if new and f"NSec/Cryptography/{new.group(1)}" in src.files:
                    made[f"{m.cls}.{m.name}"] = new.group(1)
        calls = {
            cls: set(_CALL.findall(src.files.get(f"NSec/Cryptography/{cls}", "")))
            for cls in set(made.values())
        }
        for symbol, cls in made.items():
            others = set().union(*(f for c, f in calls.items() if c != cls))
            found = _algorithm(calls[cls], others, sodium)
            if found is None:
                continue
            rule: dict[str, Any] = {"algorithm": found[0], "operation": found[1]}
            implies, units = _implied(calls[cls], others, sodium)
            # A size the class takes as a constructor parameter is NSec's choice, not
            # libsodium's default (HmacSha512's key is 64 bytes): only the literal passed counts.
            chosen = {
                _SIZE_PARAMS[n][0]
                for c in src.members
                if c.cls == f"NSec/Cryptography/{cls}" and c.name == "<ctor>"
                for _, n in c.params
                if n in _SIZE_PARAMS
            }
            implies = {k: v for k, v in implies.items() if k not in chosen}
            units = {k: v for k, v in units.items() if k not in chosen}
            sizes, size_units = _nsec_sizes(src, symbol, cls)
            implies, units = {**implies, **sizes}, {**units, **size_units}
            if implies:
                rule["implies"] = implies
                if units:
                    rule["implies_units"] = units
            per.setdefault(symbol, {})[release] = rule
    return _agreed("nsec", per, releases, arity=lambda s: 0 if ".get_" in s else -1)


def _nsec_sizes(src: Source, symbol: str, cls: str) -> tuple[dict[str, str], dict[str, str]]:
    owner, name = symbol.rsplit(".", 1)
    body = next(m.body for m in src.members if m.cls == owner and m.name == name)
    args = _call_args(body, f"new {cls}")
    if not args:
        return {}, {}
    ctors = [
        m for m in src.members
        if m.cls == f"NSec/Cryptography/{cls}" and m.name == "<ctor>" and len(m.params) == len(args)
    ]  # fmt: skip
    if len(ctors) != 1:
        return {}, {}
    implies, units = {}, {}
    for (_, pname), arg in zip(ctors[0].params, args, strict=True):
        value = _literal(arg.split(":", 1)[-1])
        if pname in _SIZE_PARAMS and isinstance(value, int):
            field, unit, factor = _SIZE_PARAMS[pname]
            implies[field], units[field] = str(value * factor), unit
    return implies, units


# --------------------------------------------------------------------------- Sodium.Core


def _sodium_core(releases: dict[str, Source], sodium: Sodium) -> list[dict[str, Any]]:
    per: dict[str, dict[str, dict[str, Any]]] = {}
    for release, src in releases.items():
        public = [m for m in src.members if m.cls.startswith("Sodium/") and m.public and m.static]
        by_class: dict[str, set[str]] = {}
        for m in src.members:
            by_class.setdefault(m.cls, set()).update(_CALL.findall(m.body))
        for m in public:
            # The method's code; an overload that only forwards: the same-named overloads'.
            text = m.body
            if not _CALL.search(text):
                text = "\n".join(o.body for o in public if o.cls == m.cls and o.name == m.name)
            others = set().union(*(f for c, f in by_class.items() if c != m.cls))
            found = _algorithm(set(_CALL.findall(text)), others, sodium)
            if found is None:
                # `crypto_pwhash(..., alg)`: its rule names no algorithm, the argument does; a
                # method that passes its own parameter there is read through it.
                passed = _passed(text, sodium)
                names = {n for _, n in m.params}
                if not any(f == "algorithm" for n in names for f, _, _ in passed.get(n, [])):
                    continue
                found = ("", "")
            symbol = f"{m.cls}.{m.name}"
            implied = _implied(set(_CALL.findall(text)), others, sodium)
            for rule in _strength_rules(m, src, sodium, found, text):
                if implied[0]:
                    rule["implies"] = {**implied[0], **rule.get("implies", {})}
                    units = {**implied[1], **rule.get("implies_units", {})}
                    if units:
                        rule["implies_units"] = units
                key = f"{symbol}#{rule.get('arity', -1)}#{rule.get('when', '')}"
                seen = per.setdefault(key, {}).setdefault(release, rule)
                if seen != rule:
                    raise ValueError(f"{release} {symbol}: overloads disagree: {seen} / {rule}")
    return _agreed("libsodium-core", per, releases)


Meaning = tuple[str, str, str]  # (field, unit, decoder) of a libsodium rule's argument


def _strength_rules(
    m: Member, src: Source, sodium: Sodium, found: tuple[str, str], text: str
) -> list[dict[str, Any]]:
    """The method's rule(s): the algorithm; its own parameters that reach a libsodium argument a
    rule reads, read as that rule reads them; for a PasswordHash strength parameter, one rule
    per enum value with what its `switch` case sets, decoded as the libsodium rule decodes it."""
    common: dict[str, Any] = {"algorithm": found[0], "operation": found[1], "arity": len(m.params)}
    meaning = _passed(text, sodium)
    rules: list[dict[str, Any]] = []
    params = []
    for i, (type_name, name) in enumerate(m.params, start=1):
        if type_name not in ("string", "byte[]"):
            for field, unit, decode in meaning.get(name, []):
                params.append(
                    {"arg": i, "field": field, "decode": decode, **({"unit": unit} if unit else {})}
                )
        if type_name in src.enums and type_name.startswith("Strength"):
            for value_name, value in src.enums[type_name].items():
                implies, units = _case_limits(src, m.cls, type_name, value_name, meaning)
                if implies:
                    rules.append({**common, "when": [{"arg": i, "int": value}],
                                  "implies": implies, **({"implies_units": units} if units else {}),
                                  "label": f"{type_name}.{value_name}"})  # fmt: skip
    if params:
        common["param"] = params
        for rule in rules:  # a strength rule reads the method's other arguments too
            rule["param"] = params
    return rules or [common]


def _passed(text: str, sodium: Sodium) -> dict[str, list[Meaning]]:
    """The variables `text` passes to a libsodium function at a position its rule reads, with
    each meaning the rule gives that position: `crypto_pwhash_str(buffer, password, len,
    opsLimit, memLimit)` -> opsLimit: iterations, memLimit: memory in bytes;
    `crypto_pwhash_scryptsalsa208sha256_str(..., opsLimit, ...)` -> scrypt's N, memory and p;
    `crypto_pwhash(..., (int)alg)` -> the algorithm (an enum of libsodium's own constants)."""
    out: dict[str, list[Meaning]] = {}
    for call in _CALL.finditer(text):
        args = _call_args(text[call.start() :], call.group(1))
        for pos, meanings in sodium.params.get(call.group(1), {}).items():
            if not args or pos > len(args):
                continue
            name = re.sub(r"^\((?:u?int|u?long|n?u?int|U?IntPtr)\)\s*", "", args[pos - 1].strip())
            if re.fullmatch(r"\w+", name):
                for meaning in meanings:
                    if meaning not in out.setdefault(name, []):
                        out[name].append(meaning)
    return out


def _case_limits(
    src: Source, cls: str, enum: str, value: str, meaning: dict[str, list[Meaning]]
) -> tuple[dict[str, str], dict[str, str]]:
    """`case Enum.Value: a = CONST; b = CONST; break;` -> what the libsodium rule decodes each
    variable's constant to, per field (implies, units)."""
    text = src.files.get(cls, "")
    case = re.search(rf"case\s+{enum}\.{value}\s*:(.*?)\bbreak\s*;", text, re.S)
    if case is None:
        return {}, {}
    implies: dict[str, str] = {}
    units: dict[str, str] = {}
    for var, expr in re.findall(r"(\w+)\s*=\s*(\w+)\s*;", case.group(1)):
        number = _literal(src.consts.get(cls, {}).get(expr, expr))
        if not isinstance(number, int):
            continue
        for field, unit, decode in meaning.get(var, []):
            decoded = run_decoder(decode, [{"int": number}], None)  # type: ignore[arg-type]
            if len(decoded) == 1:
                implies[field] = str(decoded[0])
                if unit:
                    units[field] = unit
    return implies, units


# --------------------------------------------------------------------------- IdentityModel

_IDM = "Microsoft/IdentityModel/Tokens/"


def _identitymodel(releases: dict[str, Source]) -> list[dict[str, Any]]:
    per: dict[str, dict[str, dict[str, Any]]] = {}
    for release, src in releases.items():
        for cls, param, operation in (
            ("SigningCredentials", "algorithm", "sign"),
            ("EncryptingCredentials", "alg", "encrypt"),
        ):
            text = src.files.get(_IDM + cls, "")
            if f'<param name="{param}">' not in text:
                raise ValueError(f"{release} {cls}: no <param name={param!r}> doc")
            for m in src.members:
                if m.cls != _IDM + cls or m.name != "<ctor>" or not m.public:
                    continue
                names = [n for _, n in m.params]
                if param not in names or m.params[names.index(param)][0] != "string":
                    continue
                arg = names.index(param) + 1
                rule = {
                    "operation": operation, "arity": len(m.params),
                    "param": [{"arg": arg, "field": "algorithm", "decode": d}
                              for d in ("jose_alg", "xmldsig_algorithm")],
                }  # fmt: skip
                key = f"{_IDM}{cls}.<ctor>#{len(m.params)}"
                if per.setdefault(key, {}).setdefault(release, rule) != rule:
                    raise ValueError(f"{release} {cls}: overloads of one arity differ")
    return _agreed("identitymodel", per, releases)


# --------------------------------------------------------------------------- output


def _agreed(
    library: str,
    per: dict[str, dict[str, dict[str, Any]]],
    releases: dict[str, Source],
    arity: Any = None,
) -> list[dict[str, Any]]:
    rules = []
    for key, by_release in sorted(per.items()):
        values = list(by_release.values())
        if any(v != values[0] for v in values):
            raise ValueError(f"{library} {key}: differs between releases {by_release}")
        rule = dict(values[0])
        symbol = key.split("#", 1)[0]
        label = rule.pop("label", "")
        if arity is not None and arity(symbol) >= 0:
            rule["arity"] = arity(symbol)
        cls, member = symbol.rsplit(".", 1)
        rule_id = f"lib.{library}.{cls.rsplit('/', 1)[1]}.{member}"
        if rule.get("arity", -1) >= 0 and "#" in key:
            rule_id += f".{rule['arity']}"
        if label:
            rule_id += f".{label.rsplit('.', 1)[1]}"
        rule.update({"id": rule_id, "symbols": [symbol],
                     "note": f"{library} {', '.join(sorted(by_release))}"})  # fmt: skip
        if rule.get("operation") == "":
            del rule["operation"]
        rules.append(rule)
    return rules


def build() -> str:
    sodium = _sodium()
    rules: list[dict[str, Any]] = []
    for library, make in (
        ("nsec", lambda r: _nsec(r, sodium)),
        ("libsodium-core", lambda r: _sodium_core(r, sodium)),
        ("identitymodel", _identitymodel),
    ):
        root = base._latest(f"{library}-sources")
        releases = {d.name: read_sources((d / "sources.cs").read_text(encoding="utf-8"))
                    for d in sorted(root.iterdir()) if (d / "sources.cs").is_file()}  # fmt: skip
        rules += make(releases)
    text = render(rules)
    return text.replace("generate_jvm_param_rules_libs.py", "generate_dotnet_param_rules_libs.py")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the output is stale")
    args = parser.parse_args(argv)
    text = build()
    stale = not OUT.is_file() or OUT.read_text(encoding="utf-8") != text
    if args.check:
        if stale:
            print(f"stale: {OUT.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name} ({text.count('[[rule]]')} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
