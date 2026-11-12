"""Generate JVM call-site rules for libraries beyond the JCA, from the libraries' own sources
(dossier 0033 part B).

Inputs (vendored, pinned): vendor/<library>-sources/<date>/<release>/sources.java -- the
packages the rules read, from each release's Maven `-sources.jar` (Apache-2.0 / MIT, with the
licence beside them).
Outputs: src/cbom_binary_scanner/_internal/params/jvm_rules_libs.toml and
jvm_lib_tables_generated.json (enum constant -> the string it wraps, for the `static_*` decoders).

Nothing here is a typed position. A rule names the library's **own parameter names**
(`Argon2PasswordEncoder(int saltLength, int hashLength, int parallelism, int memory, int
iterations)`): the generator finds every declared overload that has them, derives the argument
positions, and refuses a rule if any vendored release declares them differently or if two
overloads of one arity cannot be told apart by their declared types. What a parameter means
(memory in KiB, `strength` as log rounds, `cpuCost` as scrypt's N, an enum's string as the
Cipher transformation) is checked against **evidence in the library's code or Javadoc** -- a
pattern that must match in every release -- and the evidence is written into the rule's note.
A value the code fixes (`new PBEKeySpec(..., 1024, 256)`) is *extracted* from it by a capture
group, never typed here. A preset factory (`defaultsForSpringSecurity_v5_8()`,
`Encryptors.stronger(...)`) is read from its body: the constructor call it returns (directly or
through one call to another listed factory), whose literal arguments give the implied values.

    python scripts/generate_jvm_param_rules_libs.py           # write
    python scripts/generate_jvm_param_rules_libs.py --check   # exit 1 if an output is stale
"""

from __future__ import annotations

import argparse
import ast
import json
import operator
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base

from cbom_binary_scanner._internal.params.jvm_decode import jca_hash, jca_mode, jca_padding

ROOT = base.ROOT
OUT = base.PARAMS / "jvm_rules_libs.toml"
OUT_TABLES = base.PARAMS / "jvm_lib_tables_generated.json"


# --------------------------------------------------------------------------- the Java reader


@dataclass(frozen=True)
class Member:
    cls: str  # internal name, `org/springframework/.../Argon2PasswordEncoder`
    name: str  # `<init>` or the method name
    params: tuple[tuple[str, str], ...]  # (type, name)
    static: bool
    doc: str
    body: str


def _strip_comments(text: str) -> str:
    return re.sub(r"/\*(?!\*).*?\*/|//[^\n]*", " ", text, flags=re.S)


def _body(text: str, at: int) -> str:
    depth = 0
    for i in range(at, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0 and text[i] == "}":
            return text[at : i + 1]
    return text[at:]


def _params(text: str) -> tuple[tuple[str, str], ...]:
    depth, part, parts = 0, "", []
    for ch in text:
        depth += ch == "<"
        depth -= ch == ">"
        if ch == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += ch
    parts.append(part)
    out = []
    for p in parts:
        p = re.sub(r"@\w+(\([^)]*\))?\s*", "", p).replace("final ", "").strip()
        if p:
            type_name, _, name = p.rpartition(" ")
            out.append((type_name.strip(), name.strip()))
    return tuple(out)


def read_members(sources: str) -> tuple[dict[str, str], list[Member]]:
    """Every public constructor and method of every top-level class in a vendored sources file;
    also each file's text by internal class name."""
    files: dict[str, str] = {}
    members: list[Member] = []
    parts = re.split(r"^==== (\S+) ====\n", sources, flags=re.M)
    for path, text in zip(parts[1::2], parts[2::2], strict=True):
        cls = path.removesuffix(".java")
        files[cls] = text
        simple = cls.rsplit("/", 1)[1]
        clean = _strip_comments(text)
        pattern = (
            r"(/\*\*(?:(?!\*/).)*\*/\s*)?(?:@\w+(?:\([^)]*\))?\s*)*public\s+(static\s+)?(?:final\s+)?"
            r"(?:<[^>]+>\s+)?(?:([\w.<>\[\], ?]+?)\s+)?(\w+)\s*\(([^)]*)\)\s*(?:throws [\w., ]+)?\{"
        )
        for m in re.finditer(pattern, clean, re.S):
            ret, name = m.group(3), m.group(4)
            if ret is None and name != simple:
                continue  # neither a constructor of this class nor a method
            members.append(Member(
                cls, "<init>" if ret is None else name, _params(m.group(5)),
                bool(m.group(2)), m.group(1) or "", _body(clean, m.end() - 1),
            ))  # fmt: skip
    return files, members


def _constants(text: str) -> dict[str, str]:
    """A class's `static final` constants, name -> initializer text."""
    return dict(re.findall(r"static\s+final\s+[\w<>]+\s+(\w+)\s*=\s*([^;]+);", text))


def _enum_strings(text: str, enum: str) -> dict[str, str]:
    """`enum CipherAlgorithm { CBC(AES_CBC_ALGORITHM, ...), GCM(...); ...}` -> each constant's
    first constructor argument, resolved through the class's constants to a string literal.
    A constant whose first argument is not a string stops the build."""
    m = re.search(rf"\benum\s+{enum}\s*\{{([^;]*);", _strip_comments(text), re.S)
    if m is None:
        raise ValueError(f"enum {enum} not declared")
    constants = _constants(text)
    out = {}
    for entry in _split_args(m.group(1)):  # the top-level `NAME(args)` entries only
        call = re.fullmatch(r"\s*(\w+)\s*\((.*)\)\s*", entry, re.S)
        if call is None:
            raise ValueError(f"enum {enum}: cannot read entry {entry.strip()!r}")
        name, first = call.group(1), (_split_args(call.group(2)) or [""])[0]
        value = constants.get(first.strip(), first).strip()
        if not re.fullmatch(r'"[^"\\]*"', value):
            raise ValueError(f"enum {enum}.{name}: first argument {first!r} is not a string")
        out[name] = value[1:-1]
    if not out:
        raise ValueError(f"enum {enum}: no constants read")
    return out


def _call_args(body: str, callee: str) -> list[str] | None:
    """The argument texts of the first `callee(...)` in `body` (balanced parentheses), or None."""
    m = re.search(rf"(?<![\w.]){re.escape(callee)}\s*\(", body)
    if m is None:
        return None
    depth, start = 0, m.end() - 1
    for i in range(start, len(body)):
        depth += {"(": 1, ")": -1}.get(body[i], 0)
        if depth == 0:
            return [a.strip() for a in _split_args(body[start + 1 : i])]
    return None


def _split_args(text: str) -> list[str]:
    # `<<` / `>>` / `>>>` are shifts, not generic brackets: mask them while counting depth.
    masked = re.sub(r"<<|>>>?", lambda m: " " * len(m.group()), text)
    depth, part, out = 0, "", []
    for ch, real in zip(masked, text, strict=True):
        depth += ch in "(<"
        depth -= ch in ")>"
        ch = real
        if ch == "," and depth == 0:
            out.append(part)
            part = ""
        else:
            part += ch
    return [*out, part] if part.strip() else out


# --------------------------------------------------------------------------- what the rules say


@dataclass(frozen=True)
class Param:
    name: str  # the library's own parameter name
    field: str
    decode: str
    unit: str = ""
    with_name: str = ""  # a second parameter the decoder needs (scrypt: N with r)
    java_type: str = ""  # a static-field decoder: the enum it takes (simple name)


@dataclass(frozen=True)
class Extract:
    """A value the library's code fixes, taken from it by `pattern`'s one group (the same in
    every release); implied where the call's overloads all declare parameter `needs`."""

    field: str
    unit: str
    pattern: str
    needs: str


@dataclass(frozen=True)
class Spec:
    library: str
    cls: str
    member: str  # "<init>" or a method name
    params: tuple[Param, ...]
    algorithm: str
    operation: str
    evidence: tuple[str, ...]  # patterns that must match the class's source in every release
    presets: tuple[str, ...] = ()  # static factories whose body returns `new <cls>(literals...)`
    factories: tuple[str, ...] = ()  # the same, in another class: `pkg/Class.method`
    enums: tuple[str, ...] = ()  # nested enums whose constants wrap a string (`static_*`)
    extracts: tuple[Extract, ...] = ()


SPRING = "org/springframework/security/crypto/"
_ENCRYPTORS = SPRING + "encrypt/Encryptors."
SPECS: tuple[Spec, ...] = (
    Spec("spring-security-crypto", SPRING + "argon2/Argon2PasswordEncoder", "<init>", (
        Param("saltLength", "salt_size", "int", "bytes"),
        Param("hashLength", "output_size", "int", "bytes"),
        Param("parallelism", "parallelism", "int"),
        Param("memory", "memory_cost", "kib_bytes", "bytes"),
        Param("iterations", "iterations", "int"),
    ), "Argon2id", "derive",
        (r"withMemoryAsKB\(this\.memory\)", r"Argon2Parameters\.ARGON2_id"),
        ("defaultsForSpringSecurity_v5_2", "defaultsForSpringSecurity_v5_8")),
    Spec("spring-security-crypto", SPRING + "scrypt/SCryptPasswordEncoder", "<init>", (
        Param("cpuCost", "iterations", "int"),
        Param("cpuCost", "memory_cost", "scrypt_memory", "bytes", with_name="memoryCost"),
        Param("parallelization", "parallelism", "int"),
        Param("keyLength", "output_size", "int", "bytes"),
        Param("saltLength", "salt_size", "int", "bytes"),
    ), "scrypt", "derive",
        (r"cpuCost cpu cost of the algorithm \(as defined in scrypt this is N\)",
         r"memoryCost memory cost of the algorithm \(as defined in scrypt this is r\)"),
        ("defaultsForSpringSecurity_v4_1", "defaultsForSpringSecurity_v5_8")),
    Spec("spring-security-crypto", SPRING + "bcrypt/BCryptPasswordEncoder", "<init>", (
        Param("strength", "iterations", "pow2"),
    ), "bcrypt", "derive", (r"@param strength the log rounds to use",)),
    Spec("spring-security-crypto", SPRING + "password/Pbkdf2PasswordEncoder", "<init>", (
        Param("saltLength", "salt_size", "int", "bytes"),
        Param("iterations", "iterations", "int"),
        Param("secretKeyFactoryAlgorithm", "hash_algorithm", "jca_hash_static",
              java_type="SecretKeyFactoryAlgorithm"),
    ), "PBKDF2", "derive",
        (r"enum SecretKeyFactoryAlgorithm",
         r"algorithmName = secretKeyFactoryAlgorithm\.name\(\);",
         r"SecretKeyFactory\.getInstance\(this\.algorithm\)"),
        ("defaultsForSpringSecurity_v5_5", "defaultsForSpringSecurity_v5_8")),
    # The enum's string is the Cipher transformation (`newCipher(this.toString())`, which
    # returns it); the key is AES; a password is stretched to a 256-bit key.
    Spec("spring-security-crypto", SPRING + "encrypt/AesBytesEncryptor", "<init>", (
        Param("alg", "mode", "static_jca_mode", java_type="CipherAlgorithm"),
        Param("alg", "padding", "static_jca_padding", java_type="CipherAlgorithm"),
    ), "AES", "encrypt",
        (r"CipherUtils\.newCipher\(this\.toString\(\)\)", r"return this\.name;",
         r'new SecretKeySpec\(secretKey\.getEncoded\(\), "AES"\)'),
        factories=tuple(_ENCRYPTORS + f for f in
                        ("stronger", "standard", "delux", "text", "queryableText")),
        enums=("CipherAlgorithm",),
        extracts=(Extract("key_size", "bits", r"new PBEKeySpec\(password\.toCharArray\(\), "
                          r"Hex\.decode\(salt\), \d+, (\d+)\)", "password"),)),
)  # fmt: skip

_STATIC_DECODERS = frozenset({"jca_hash_static", "static_jca_mode", "static_jca_padding"})


# --------------------------------------------------------------------------- building


_BINOP = {ast.LShift: operator.lshift, ast.Mult: operator.mul, ast.Add: operator.add,
          ast.Sub: operator.sub}  # fmt: skip


def _literal(
    text: str, constants: dict[str, str] | None = None, depth: int = 0
) -> int | str | None:
    """An int expression (`1 << 14`, `16384`), an enum constant (`X.PBKDF2WithHmacSHA256`), or
    one of the class's own `static final` constants (`DEFAULT_MEMORY`), resolved from it."""
    text = text.strip().rstrip("L")
    if constants and text in constants and depth < 5:
        return _literal(constants[text], constants, depth + 1)
    if m := re.fullmatch(r"(?:\w+\.)*(\w+)\.(\w+)", text):
        return f"{m.group(1)}.{m.group(2)}"

    def value(node: ast.AST) -> int:
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOP:
            return int(_BINOP[type(node.op)](value(node.left), value(node.right)))
        raise ValueError(text)

    try:
        return value(ast.parse(text, mode="eval").body)
    except (ValueError, SyntaxError):
        return None


_INTEGRAL = re.compile(r"^(int|long|short|byte|Integer|Long|Short|Byte)$")


def _readable_as(decode: str, java_type: str, type_name: str) -> bool:
    """Whether a value of declared `type_name` could be read by `decode` (int decoders take
    integral constants; a static-field decoder takes its own enum only)."""
    if decode in _STATIC_DECODERS:
        return type_name.rsplit(".", 1)[-1] == java_type
    if decode in ("int", "kib_bytes", "pow2", "scrypt_memory"):
        return bool(_INTEGRAL.match(type_name))
    raise ValueError(f"no declared-type check for decoder {decode!r}")


def _positions(spec: Spec, overloads: list[tuple[tuple[str, str], ...]]) -> dict[str, list[int]]:
    """Per parameter name, the positions it takes in the overloads of one arity. A name at
    different positions (`(int strength, SecureRandom)` / `(BCryptVersion, int strength)`) is
    read at all of them only if, in every other overload, that position holds a type its
    decoder can never read -- otherwise the overloads cannot be told apart and it stops. The
    name's own declared type must be one its decoder reads."""
    decoders = {p.name: (p.decode, p.java_type) for p in spec.params} | {
        p.with_name: (p.decode, "") for p in spec.params if p.with_name
    }
    out: dict[str, list[int]] = {}
    for name, (decode, java_type) in decoders.items():
        places = sorted(
            {[n for _, n in o].index(name) + 1 for o in overloads if name in [n for _, n in o]}
        )
        for place in places:
            for o in overloads:
                names = [n for _, n in o]
                if name in names and names.index(name) + 1 == place:
                    if not _readable_as(decode, java_type, o[place - 1][0]):
                        raise ValueError(f"{spec.cls}: {name} is declared {o[place - 1][0]}")
                    continue
                if _readable_as(decode, java_type, o[place - 1][0]):
                    raise ValueError(f"{spec.cls}: {name} at {place} clashes with {o}")
        if places:
            out[name] = places
    return out


Arg = tuple[str, str, dict[str, str]]  # an argument's text, its known type, its class's constants


def _type_of(text: str, params: tuple[tuple[str, str], ...]) -> str:
    """What an argument's text is known to be: the caller's own parameter's declared type,
    `String` for `x.toString()` or a string literal, `int` for a number, the enum for
    `Enum.CONSTANT`; "" when unknown."""
    t = text.strip()
    declared = {n: ty for ty, n in params}
    if t in declared:
        return declared[t]
    if t.endswith(".toString()") or re.fullmatch(r'"[^"\\]*"', t):
        return "String"
    if isinstance(_literal(t), int):
        return "int"
    if m := re.fullmatch(r"(?:\w+\.)*([A-Z]\w*)\.[A-Za-z_]\w*", t):
        return m.group(1)
    return ""


def _fits(known: str, declared: str) -> bool:
    if not known or known == declared.rsplit(".", 1)[-1]:
        return True
    if known == "String":
        return declared == "CharSequence"
    return known == "int" and bool(_INTEGRAL.match(declared))


def _delegate(
    args: list[Arg], cls: str, files: dict[str, str], members: list[Member]
) -> tuple[list[Arg], frozenset[str]]:
    """Follow `this(...)`: the one constructor of `cls` whose declared types fit `args` (none
    or several: stop), when its body only delegates, gives the delegated call's arguments --
    its own parameters replaced by the caller's -- and so on. Also the parameter names of every
    constructor the call is known to pass through (`password`: the key is derived from one)."""
    passed: set[str] = set()
    for _ in range(5):
        fitting = [
            m for m in members
            if m.cls == cls and m.name == "<init>" and len(m.params) == len(args)
            and all(_fits(k, d) for (_, k, _), (d, _) in zip(args, m.params, strict=True))
        ]  # fmt: skip
        if len(fitting) != 1:
            break
        passed |= {n for _, n in fitting[0].params}
        inner = _call_args(fitting[0].body, "this")
        if not re.match(r"\{\s*this\s*\(", fitting[0].body) or inner is None:
            break
        own = {n: a for (_, n), a in zip(fitting[0].params, args, strict=True)}
        constants = _constants(files.get(cls, ""))
        args = [own.get(x.strip(), (x, _type_of(x, ()), constants)) for x in inner]
    return args, frozenset(passed)


def _factory_args(
    target: str, spec: Spec, files: dict[str, str], members: list[Member], within: set[str]
) -> tuple[list[Arg], frozenset[str]] | None:
    """The arguments of the `new <cls>(...)` a static factory `pkg/Class.method` returns,
    directly or through one call to another factory in `within`, followed through the
    constructor's own delegation. None when the body has neither."""
    cls, _, name = target.rpartition(".")
    for m in members:
        if m.cls != cls or m.name != name or not m.static:
            continue
        texts = _call_args(m.body, f"new {spec.cls.rsplit('/', 1)[1]}")
        if texts is not None:
            constants = _constants(files.get(cls, ""))
            args = [(x, _type_of(x, m.params), constants) for x in texts]
            return _delegate(args, spec.cls, files, members)
        for other in sorted(within - {target}):
            if _call_args(m.body, other.rpartition(".")[2]) is not None:
                return _factory_args(other, spec, files, members, set())
    return None


def _rules_for(
    spec: Spec, releases: dict[str, tuple[dict[str, str], list[Member]]], tables: dict[str, str]
) -> list[dict[str, Any]]:
    overloads: dict[int, set[tuple[tuple[str, str], ...]]] = {}
    seen_in: dict[int, list[str]] = {}
    presets: dict[str, dict[str, Any]] = {}
    extracted: dict[str, dict[str, str]] = {}
    simple = spec.cls.rsplit("/", 1)[1]
    for release, (files, members) in releases.items():
        text = files.get(spec.cls)
        if text is None:
            continue
        for pattern in spec.evidence:
            if not re.search(pattern, text):
                raise ValueError(f"{release} {spec.cls}: evidence {pattern!r} not found")
        for enum in spec.enums:
            for constant, value in _enum_strings(text, enum).items():
                key = f"{spec.cls}${enum}.{constant}"
                if tables.setdefault(key, value) != value:
                    raise ValueError(f"{key}: {value!r} in {release}, {tables[key]!r} elsewhere")
        for x in spec.extracts:
            found = re.findall(x.pattern, text)
            if len(set(found)) != 1:
                raise ValueError(f"{release} {spec.cls}: {x.field} reads {found}")
            extracted.setdefault(x.field, {})[release] = found[0]
        names = {p.name for p in spec.params} | {p.with_name for p in spec.params if p.with_name}
        for m in members:
            if m.cls != spec.cls or m.name != spec.member:
                continue
            declared = [n for _, n in m.params]
            overloads.setdefault(len(declared), set()).add(m.params)
            if names & set(declared):
                seen_in.setdefault(len(declared), []).append(release)
        targets = [f"{spec.cls}.{p}" for p in spec.presets] + list(spec.factories)
        for target in targets:
            cls, _, name = target.rpartition(".")
            if not any(m.cls == cls and m.name == name for m in members):
                continue
            # A release that has the factory but whose body is not read blocks the rule.
            resolved = _factory_args(target, spec, files, members, set(spec.factories))
            presets.setdefault(target, {})[release] = (
                None
                if resolved is None
                else ([_literal(x, c) for x, _, c in resolved[0]], resolved[1])
            )
        # A constructor alone at its arity that only delegates (`this(password, salt, null)`)
        # implies what the call it delegates to fixes.
        own = [m for m in members if m.cls == spec.cls and m.name == spec.member == "<init>"]
        for m in own:
            if sum(len(o.params) == len(m.params) for o in own) != 1:
                continue
            start: list[Arg] = [(n, ty, {}) for ty, n in m.params]
            args, passed = _delegate(start, spec.cls, files, members)
            key = f"{spec.cls}.<init>#{len(m.params)}"
            presets.setdefault(key, {})[release] = (
                ([_literal(x, c) for x, _, c in args], passed) if args != start else None
            )
    for field, per_release in extracted.items():
        if len(set(per_release.values())) != 1:
            raise ValueError(f"{spec.cls}: {field} differs between releases {per_release}")
    fixed = {f: next(iter(v.values())) for f, v in extracted.items()}
    positions_by_arity = {a: _positions(spec, sorted(found)) for a, found in overloads.items()}
    rules: list[dict[str, Any]] = []
    for arity in sorted(seen_in):
        positions = positions_by_arity[arity]
        params = []
        for p in spec.params:
            if p.name not in positions or (p.with_name and p.with_name not in positions):
                continue
            if p.with_name and (len(positions[p.name]) > 1 or len(positions[p.with_name]) > 1):
                continue  # a two-argument value needs one fixed pair
            for place in positions[p.name]:
                entry: dict[str, Any] = {"arg": place, "field": p.field, "decode": p.decode}
                if p.unit:
                    entry["unit"] = p.unit
                if p.with_name:
                    entry["with_arg"] = positions[p.with_name][0]
                params.append(entry)
        rule: dict[str, Any] = {
            "id": f"lib.{spec.library}.{simple}.{spec.member.strip('<>')}.{arity}",
            "symbols": [f"{spec.cls}.{spec.member}"], "arity": arity,
            "algorithm": spec.algorithm, "operation": spec.operation, "param": params,
            "note": f"{spec.library} {', '.join(sorted(set(seen_in[arity])))}; evidence: "
                    + "; ".join(spec.evidence),
        }  # fmt: skip
        # names every overload of this arity declares
        common = set.intersection(*({n for _, n in o} for o in overloads[arity]))
        _add_extracted(rule, spec, fixed, common.__contains__)
        rules.append(rule)
    rules += _preset_rules(spec, presets, positions_by_arity, fixed, tables, set(seen_in))
    return rules


def _add_extracted(
    rule: dict[str, Any],
    spec: Spec,
    fixed: dict[str, str],
    declares: Callable[[str], bool],
) -> None:
    """Imply each extracted value when the call is known to declare its `needs` (`(String
    password, ...)`: a 256-bit key; the `SecretKey` overload brings its own)."""
    for x in spec.extracts:
        if declares(x.needs):
            rule.setdefault("implies", {})[x.field] = fixed[x.field]
            if x.unit:
                rule.setdefault("implies_units", {})[x.field] = x.unit


def _preset_rules(
    spec: Spec,
    presets: dict[str, dict[str, Any]],
    positions_by_arity: dict[int, dict[str, list[int]]],
    fixed: dict[str, str],
    tables: dict[str, str],
    seen_arities: set[int],
) -> list[dict[str, Any]]:
    """A preset whose literal arguments agree in every release that has it -> implied values;
    none when a release has it but its body was not read."""
    out = []
    for target, per_release in sorted(presets.items()):
        member, _, own_arity = target.partition("#")
        if own_arity and int(own_arity) in seen_arities:
            continue  # that arity's rule reads its arguments
        values = list(per_release.values())
        if any(v is None for v in values):
            continue
        if any(v != values[0] for v in values):
            raise ValueError(f"{target}: differs between releases {per_release}")
        literals, passed = values[0]
        positions = positions_by_arity.get(len(literals), {})
        rule: dict[str, Any] = {"implies": {}, "implies_units": {}}
        for p in spec.params:
            place = _place(p.name, p.decode, positions, literals)
            if place is None:
                continue
            value = _implied(p, literals[place - 1], literals, positions, tables)
            if value is not None:
                rule["implies"][p.field] = str(value)
                if p.unit:
                    rule["implies_units"][p.field] = p.unit
        _add_extracted(rule, spec, fixed, passed.__contains__)
        if not rule["implies"]:
            continue
        cls, _, name = member.rpartition(".")
        if own_arity:
            rule["arity"] = int(own_arity)
            name = f"init.{own_arity}"
        rule.update({
            "id": f"lib.{spec.library}.{cls.rsplit('/', 1)[1]}.{name}", "symbols": [member],
            "algorithm": spec.algorithm, "operation": spec.operation,
            "note": f"{spec.library} preset, read from its body in "
                    f"{', '.join(sorted(per_release))}",
        })  # fmt: skip
        if not rule["implies_units"]:
            del rule["implies_units"]
        out.append(rule)
    return out


def _place(
    name: str, decode: str, positions: dict[str, list[int]], literals: list[object]
) -> int | None:
    """The position of `name` in this preset's call: the one candidate whose literal has the
    kind the decoder reads (a number, or a constant reference); None when not exactly one."""
    wanted = str if decode in _STATIC_DECODERS else int
    fits = [x for x in positions.get(name, []) if isinstance(literals[x - 1], wanted)]
    return fits[0] if len(fits) == 1 else None


def _implied(
    p: Param,
    raw: object,
    literals: list[object],
    positions: dict[str, list[int]],
    tables: dict[str, str],
) -> object:
    """The value a literal argument gives, through the same decoders the scanner runs."""
    if p.decode == "int" and isinstance(raw, int):
        return raw
    if p.decode == "kib_bytes" and isinstance(raw, int):
        return raw * 1024
    if p.decode == "pow2" and isinstance(raw, int):
        return 1 << raw
    if p.decode == "scrypt_memory" and isinstance(raw, int):
        place = _place(p.with_name, p.decode, positions, literals)
        r = literals[place - 1] if place is not None else None
        return 128 * raw * r if isinstance(r, int) else None
    if not isinstance(raw, str) or raw.split(".", 1)[0] != p.java_type:
        return None
    decoded: list[str | int] = []
    if p.decode == "jca_hash_static":
        decoded = jca_hash([{"str": raw.split(".", 1)[1]}], None)
    else:
        strings = [v for k, v in tables.items() if k.endswith(f"${raw}")]
        decode = jca_mode if p.decode == "static_jca_mode" else jca_padding
        decoded = decode([{"str": s} for s in strings], None) if len(strings) == 1 else []
    return decoded[0] if len(decoded) == 1 else None


def render(rules: list[dict[str, Any]]) -> str:
    lines = ["# GENERATED by scripts/generate_jvm_param_rules_libs.py from vendor/*-sources (the",
             "# libraries' own declarations and code; dossier 0033). Do not edit.", ""]  # fmt: skip
    keys = ("algorithm", "operation", "symbols", "arity", "implies", "implies_units", "note")
    for rule in rules:
        lines += ["[[rule]]", f"id = {base._toml_value(rule['id'])}", 'origin = "library-sources"']
        lines += [f"{k} = {base._toml_value(rule[k])}" for k in keys if k in rule]
        for p in rule.get("param", []):
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def build() -> tuple[str, str]:
    rules: list[dict[str, Any]] = []
    tables: dict[str, str] = {}
    for library in sorted({s.library for s in SPECS}):
        root = base._latest(f"{library}-sources")
        releases = {d.name: read_members((d / "sources.java").read_text(encoding="utf-8"))
                    for d in sorted(root.iterdir()) if (d / "sources.java").is_file()}  # fmt: skip
        for spec in (s for s in SPECS if s.library == library):
            rules += _rules_for(spec, releases, tables)
    table_text = json.dumps(
        {
            "_generated_by": "scripts/generate_jvm_param_rules_libs.py (dossier 0033)",
            "enum_strings": dict(sorted(tables.items())),
        },
        indent=1,
    )
    return render(rules), table_text + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if an output is stale")
    args = parser.parse_args(argv)
    outputs = dict(zip((OUT, OUT_TABLES), build(), strict=True))
    stale = [p for p, t in outputs.items() if not p.is_file() or p.read_text("utf-8") != t]
    if args.check:
        for p in stale:
            print(f"stale: {p.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for p, t in outputs.items():
        p.write_text(t, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name} ({outputs[OUT].count('[[rule]]')} rules), {OUT_TABLES.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
