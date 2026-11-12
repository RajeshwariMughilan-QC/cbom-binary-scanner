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

from cbom_binary_scanner._internal.params.decode import decode as run_decoder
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


def _masked(text: str) -> str:
    """Comments and string literals as spaces, so positions still line up with `text`."""
    return re.sub(
        r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"',
        lambda m: " " * len(m.group()),
        text,
        flags=re.S,
    )


def _class_spans(clean: str, cls: str) -> list[tuple[int, int, str]]:
    """(start, end, internal name) of every class / enum / interface body in a file; a nested
    one is `Outer$Inner`."""
    masked = _masked(clean)
    package = cls.rsplit("/", 1)[0]
    spans: list[tuple[int, int, str]] = []
    for d in re.finditer(r"(?<![\w.@])(?:class|enum|interface)\s+(\w+)[^;{]*\{", masked):
        start = d.end() - 1
        end = start + len(_body(masked, start))
        parents = [s for s in spans if s[0] < start < s[1]]
        parent = min(parents, key=lambda s: s[1] - s[0]) if parents else None
        name = f"{parent[2]}${d.group(1)}" if parent else f"{package}/{d.group(1)}"
        spans.append((start, end, name))
    return spans


def superclasses(files: dict[str, str]) -> dict[str, str]:
    """Each vendored top-level class -> the class it `extends` (imported or same package)."""
    out: dict[str, str] = {}
    for cls, text in files.items():
        masked = _masked(text)
        simple = cls.rsplit("/", 1)[1]
        m = re.search(rf"\bclass\s+{simple}\b(?:<[^{{]*?>)?\s+extends\s+([\w.]+)", masked)
        if m is None:
            continue
        parent = m.group(1)
        imported = re.search(rf"^import\s+([\w.]+\.{re.escape(parent)});", masked, re.M)
        if imported:
            out[cls] = imported.group(1).replace(".", "/")
        elif "." in parent:
            out[cls] = parent.replace(".", "/")
        else:
            out[cls] = f"{cls.rsplit('/', 1)[0]}/{parent}"
    return out


def read_members(sources: str) -> tuple[dict[str, str], list[Member]]:
    """Every public constructor and method of every class (nested ones as `Outer$Inner`) in a
    vendored sources file; also each file's text by internal class name."""
    files: dict[str, str] = {}
    members: list[Member] = []
    parts = re.split(r"^==== (\S+) ====\n", sources, flags=re.M)
    for path, text in zip(parts[1::2], parts[2::2], strict=True):
        cls = path.removesuffix(".java")
        files[cls] = text
        clean = _strip_comments(text)
        spans = _class_spans(clean, cls)
        pattern = (
            r"(/\*\*(?:(?!\*/).)*\*/\s*)?(?:@\w+(?:\([^)]*\))?\s*)*public\s+(static\s+)?(?:final\s+)?"
            r"(?:<[^>]+>\s+)?(?:([\w.<>\[\], ?]+?)\s+)?(\w+)\s*\(([^)]*)\)\s*(?:throws [\w., ]+)?\{"
        )
        for m in re.finditer(pattern, clean, re.S):
            ret, name = m.group(3), m.group(4)
            inside = [s for s in spans if s[0] < m.start(4) < s[1]]
            owner = min(inside, key=lambda s: s[1] - s[0])[2] if inside else cls
            if ret is None and name != owner.rsplit("/", 1)[1].rsplit("$", 1)[-1]:
                continue  # neither a constructor of this class nor a method
            members.append(Member(
                owner, "<init>" if ret is None else name, _params(m.group(5)),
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
    # classes whose `public static final X NAME = new X("string", ...)` constants wrap a string
    constant_classes: tuple[str, ...] = ()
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

# Apache Commons Crypto: its factories take a JCA transformation ("AES/CBC/PKCS5Padding"),
# read as `Cipher.getInstance`'s is (jvm_rules_pqca.toml): no operation, the same decoders.
_COMMONS = "org/apache/commons/crypto/"
_TRANSFORMATION = tuple(
    Param("transformation", f, d)
    for f, d in (("algorithm", "jca_algorithm"), ("mode", "jca_mode"), ("padding", "jca_padding"),
                 ("hash_algorithm", "jca_hash"))
)  # fmt: skip
SPECS += (
    Spec("commons-crypto", _COMMONS + "cipher/CryptoCipherFactory", "getCryptoCipher",
         _TRANSFORMATION, "", "",
         (r"@param transformation\s+algorithm/mode/padding",
          r"@param transformation the name of the transformation, e\.g\.,")),
    Spec("commons-crypto", _COMMONS + "utils/Utils", "getCipherInstance", _TRANSFORMATION, "", "",
         (r"@param transformation the name of the transformation, e\.g\.,",
          r"CryptoCipherFactory\.getCryptoCipher\(transformation")),
)  # fmt: skip

# JOSE (dossier 0033): the JWS / JWE `alg` a header is built with, named as Python's JOSE rules
# name it (`jose_alg`). Nimbus passes constants (`JWSAlgorithm.RS256 = new JWSAlgorithm("RS256",
# ...)`, read into the table); jose4j passes the string (`AlgorithmIdentifiers.RSA_USING_SHA256`
# is a compile-time constant, inlined). A JWE header's content encryption (`enc`) has no field of
# its own beside `alg` at the same call: not read (the dossier lists it).
_NIMBUS = "com/nimbusds/jose/"
_JOSE4J = "org/jose4j/"
SPECS += (*(
    Spec("nimbus-jose-jwt", _NIMBUS + cls, "<init>",
         (Param("alg", "algorithm", "jose_alg_static", java_type=types),), "", op,
         (rf"@param alg\s+The {kind} algorithm",),
         constant_classes=(_NIMBUS + table,))
    for cls, types, op, kind, table in (
        ("JWSHeader", "JWSAlgorithm", "sign", "JWS", "JWSAlgorithm"),
        ("JWSHeader$Builder", "JWSAlgorithm", "sign", "JWS", "JWSAlgorithm"),
        ("JWEHeader", "JWEAlgorithm|Algorithm", "encrypt", "JWE", "JWEAlgorithm"),
        ("JWEHeader$Builder", "JWEAlgorithm", "encrypt", "JWE", "JWEAlgorithm"),
    )
),
    Spec("jose4j", _JOSE4J + "jwx/JsonWebStructure", "setAlgorithmHeaderValue",
         (Param("alg", "algorithm", "jose_alg"),), "", "",
         (r"setHeader\(HeaderParameterNames\.ALGORITHM, alg\)",)),
    Spec("jose4j", _JOSE4J + "jwe/JsonWebEncryption", "setEncryptionMethodHeaderParameter",
         (Param("enc", "algorithm", "jose_alg"),), "", "encrypt",
         (r"setHeader\(HeaderParameterNames\.ENCRYPTION_METHOD, enc\)",)),
)  # fmt: skip

_STATIC_DECODERS = frozenset(
    {"jca_hash_static", "static_jca_mode", "static_jca_padding", "jose_alg_static"}
)


# --------------------------------------------------------------------------- building


_BINOP = {ast.LShift: operator.lshift, ast.Mult: operator.mul, ast.Add: operator.add,
          ast.Sub: operator.sub, ast.Div: operator.floordiv,  # Java / C# int division
          ast.FloorDiv: operator.floordiv}  # fmt: skip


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
        return type_name.rsplit(".", 1)[-1] in java_type.split("|")
    if decode in ("int", "kib_bytes", "pow2", "scrypt_memory"):
        return bool(_INTEGRAL.match(type_name))
    if decode in ("jca_algorithm", "jca_hash", "jca_mode", "jca_padding", "jose_alg"):
        return type_name == "String"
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
    heirs: dict[str, list[str]] = {}
    for release, (files, members) in releases.items():
        text = files.get(spec.cls.split("$", 1)[0])  # a nested class is in its outer's file
        if text is None:
            continue
        for constant_class in spec.constant_classes:
            source = files.get(constant_class)
            if source is None:
                raise ValueError(f"{release}: {constant_class} not vendored")
            simple_name = constant_class.rsplit("/", 1)[1]
            found = re.findall(
                rf"public\s+static\s+final\s+{simple_name}\s+(\w+)\s*=\s*new\s+{simple_name}"
                rf'\(\s*"([^"]+)"',
                source,
            )
            if not found:
                raise ValueError(f"{release} {constant_class}: no constants read")
            for constant, value in found:
                key = f"{constant_class}.{constant}"
                if tables.setdefault(key, value) != value:
                    raise ValueError(f"{key}: {value!r} in {release}, {tables[key]!r} elsewhere")
        if spec.member != "<init>":
            # Subclasses that do not redeclare the method: compiled calls name the receiver's
            # static type (`JsonWebSignature.setAlgorithmHeaderValue`), not the declaring class.
            parents = superclasses(files)
            for cls in parents:
                chain, seen = cls, set()
                while chain in parents and chain not in seen:
                    seen.add(chain)
                    chain = parents[chain]
                    if chain == spec.cls:
                        overrides = any(m.cls == cls and m.name == spec.member for m in members)
                        if not overrides:
                            heirs.setdefault(cls, []).append(release)
                        break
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
        symbols = [spec.cls, *sorted(heirs)]
        rule: dict[str, Any] = {
            "id": f"lib.{spec.library}.{simple}.{spec.member.strip('<>')}.{arity}",
            "symbols": [f"{s}.{spec.member}" for s in symbols], "arity": arity,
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


# --------------------------------------------------------------------------- configurable objects
#
# A library object configured by setters (Jasypt: `enc.setAlgorithm("PBEWithMD5AndDES")`,
# `enc.setKeyObtentionIterations(1000)`). From the sources: which field each setter assigns
# (`this.algorithm = algorithm;`), where the code uses that field (the `uses` pattern), the
# field's default (`private String algorithm = DEFAULT_ALGORITHM;`), the classes whose setters
# only delegate to the core's (`this.byteEncryptor.setAlgorithm(algorithm)`), and the classes
# whose constructors build one and call its setters (`BasicTextEncryptor`). A bare
# `new StandardPBEStringEncryptor()` implies no default -- it may be configured later, elsewhere
# or by `setConfig` -- its rule only makes the object tracked, so its setters' findings belong
# to it. A configuring class's constructor implies a value only when nothing public on that
# class can change it afterwards.


@dataclass(frozen=True)
class Setter:
    method: str
    params: tuple[Param, ...]  # each on the setter's one parameter, by the core's name for it
    uses: str  # where the core's code uses the field (must match in every release)


@dataclass(frozen=True)
class Configurable:
    library: str
    core: str
    wrappers: tuple[str, ...]  # classes whose setters delegate to the core's
    setters: tuple[Setter, ...]
    operation: str
    configured_by: tuple[str, ...]  # classes whose constructors build and configure one


JASYPT = "org/jasypt/"
_PBE = JASYPT + "encryption/pbe/"
_DIGEST = JASYPT + "digest/"
CONFIGURABLES: tuple[Configurable, ...] = (
    Configurable("jasypt", _PBE + "StandardPBEByteEncryptor",
        tuple(_PBE + c for c in ("StandardPBEStringEncryptor", "StandardPBEBigIntegerEncryptor",
                                 "StandardPBEBigDecimalEncryptor", "PooledPBEByteEncryptor",
                                 "PooledPBEStringEncryptor", "PooledPBEBigIntegerEncryptor",
                                 "PooledPBEBigDecimalEncryptor")),
        (Setter("setAlgorithm", (Param("algorithm", "algorithm", "jca_algorithm"),
                                 Param("algorithm", "hash_algorithm", "jca_hash")),
                r"SecretKeyFactory\.getInstance\(\s*this\.algorithm"),
         Setter("setKeyObtentionIterations",
                (Param("keyObtentionIterations", "iterations", "int"),),
                r"PBEParameterSpec\(\w+(?:\.\w+)?, this\.keyObtentionIterations\)"
                r"|\{salt, this\.keyObtentionIterations")),
        "encrypt",
        tuple(JASYPT + "util/text/" + c
              for c in ("BasicTextEncryptor", "StrongTextEncryptor", "AES256TextEncryptor"))),
    Configurable("jasypt", _DIGEST + "StandardByteDigester",
        tuple(_DIGEST + c for c in ("StandardStringDigester", "PooledByteDigester",
                                    "PooledStringDigester")),
        (Setter("setAlgorithm", (Param("algorithm", "algorithm", "jca_algorithm"),),
                r"MessageDigest\.getInstance\(this\.algorithm\)"),
         Setter("setIterations", (Param("iterations", "iterations", "int"),),
                r"i < \(this\.iterations - 1\)"),
         Setter("setSaltSizeBytes", (Param("saltSizeBytes", "salt_size", "int", "bytes"),),
                r"generateSalt\(this\.saltSizeBytes\)")),
        "digest",
        tuple(JASYPT + c for c in ("util/password/BasicPasswordEncryptor",
                                   "util/password/StrongPasswordEncryptor",
                                   "util/password/ConfigurablePasswordEncryptor",
                                   "util/digest/Digester"))),
)  # fmt: skip


def _java_value(text: str, constants: dict[str, str], depth: int = 0) -> int | str | None:
    """A string literal, an int expression, or a constant resolving to one; else None."""
    t = text.strip()
    if m := re.fullmatch(r'"([^"\\]*)"', t):
        return m.group(1)
    if t in constants and depth < 5:
        return _java_value(constants[t], constants, depth + 1)
    value = _literal(t)
    return value if isinstance(value, int) else None


def _instance_fields(text: str) -> dict[str, str]:
    """A class's instance fields with an initializer, name -> initializer text."""
    return dict(re.findall(r"private\s+(?:final\s+)?[\w<>\[\]]+\s+(\w+)\s*=\s*([^;]+);", text))


def _decoded(p: Param, value: int | str) -> str | int | None:
    """What the scanner's own decoder makes of a value the code fixes."""
    raw: dict[str, object] = {"int": value} if isinstance(value, int) else {"str": value}
    out = run_decoder(p.decode, [raw], None)  # type: ignore[arg-type]
    return out[0] if len(out) == 1 else None


def _one_param(m: Member, setter: Setter, where: str) -> str:
    if len(m.params) != 1:
        raise ValueError(f"{where}: {setter.method} takes {m.params}")
    type_name, name = m.params[0]
    for p in setter.params:
        if not _readable_as(p.decode, p.java_type, type_name):
            raise ValueError(f"{where}: {setter.method}({type_name}) is not read by {p.decode}")
    return name


def _configurable_rules(
    c: Configurable, releases: dict[str, tuple[dict[str, str], list[Member]]]
) -> list[dict[str, Any]]:
    simple = {cls: cls.rsplit("/", 1)[1] for cls in (c.core, *c.wrappers, *c.configured_by)}
    setters = {s.method: s for s in c.setters}
    defaults: dict[str, dict[str, object]] = {}  # setter -> release -> default value
    has_setter: dict[tuple[str, str], list[str]] = {}  # (class, setter) -> releases
    constructors: dict[tuple[str, int], dict[str, Any]] = {}  # (class, arity) -> release -> read
    for release, (files, members) in releases.items():
        core_text = files.get(c.core)
        if core_text is None:
            raise ValueError(f"{release}: {c.core} not vendored")
        fields, constants = _instance_fields(core_text), _constants(core_text)
        for s in c.setters:
            own = [m for m in members if m.cls == c.core and m.name == s.method]
            if len(own) != 1:
                raise ValueError(f"{release} {c.core}: {len(own)} {s.method}")
            name = _one_param(own[0], s, f"{release} {c.core}")
            if any(p.name != name for p in s.params):
                raise ValueError(f"{release} {c.core}.{s.method}: parameter is {name!r}")
            assigned = re.search(rf"this\.(\w+)\s*=\s*{name}\s*;", own[0].body)
            if assigned is None:
                raise ValueError(f"{release} {c.core}.{s.method}: assigns no field")
            if not re.search(s.uses, core_text):
                raise ValueError(f"{release} {c.core}: {s.uses!r} not found")
            initial = fields.get(assigned.group(1))
            value = _java_value(initial, constants) if initial is not None else None
            defaults.setdefault(s.method, {})[release] = value
            has_setter.setdefault((c.core, s.method), []).append(release)
        made = "|".join(re.escape(simple[x]) for x in (c.core, *c.wrappers))
        for cls in (*c.wrappers, *c.configured_by):
            text = files.get(cls)
            if text is None:
                continue  # not in this release (Pooled*: 1.9.2+)
            for s in c.setters:
                for m in (m for m in members if m.cls == cls and m.name == s.method):
                    name = _one_param(m, s, f"{release} {cls}")
                    if not re.search(rf"\.{s.method}\(\s*{name}\s*\)", m.body):
                        raise ValueError(f"{release} {cls}.{s.method}: does not delegate")
                    if not re.search(rf"new\s+(?:{made})\s*\(", text):
                        raise ValueError(f"{release} {cls}: makes no {c.core}")
                    has_setter.setdefault((cls, s.method), []).append(release)
        for cls in c.configured_by:
            for m in (m for m in members if m.cls == cls and m.name == "<init>"):
                read = _constructor_reads(
                    m, members, files.get(cls, ""), made, c, defaults, release
                )
                if read is not None:
                    key = (cls, len(m.params))
                    seen = constructors.setdefault(key, {}).setdefault(release, read)
                    if seen != read:
                        raise ValueError(f"{release} {cls}: overloads of one arity differ")
    for cls in (*c.wrappers, *c.configured_by):
        if not any(cls in files for files, _ in releases.values()):
            raise ValueError(f"{cls}: in no vendored release")
    rules: list[dict[str, Any]] = []
    for cls in (c.core, *c.wrappers):
        if any(cls in files for files, _ in releases.values()):
            rules.append({
                "id": f"lib.{c.library}.{simple[cls]}.init", "symbols": [f"{cls}.<init>"],
                "operation": c.operation,
                "note": f"{c.library}: tracked so its setters' findings belong to the object; "
                        "no default implied (it may be configured later or by setConfig)",
            })  # fmt: skip
    for (cls, method), seen_in in sorted(has_setter.items()):
        s = setters[method]
        rules.append({
            "id": f"lib.{c.library}.{simple[cls]}.{method}", "symbols": [f"{cls}.{method}"],
            "arity": 1, "operation": c.operation,
            "param": [_param_entry(p, 1) for p in s.params],
            "note": f"{c.library} {', '.join(sorted(set(seen_in)))}; field used: {s.uses}",
        })  # fmt: skip
    for (cls, arity), per_release in sorted(constructors.items()):
        values = list(per_release.values())
        if any(v != values[0] for v in values):
            raise ValueError(f"{cls} ({arity}): differs between releases {per_release}")
        rule = _constructor_rule(c, cls, simple[cls], arity, values[0], sorted(per_release))
        if rule is not None:
            rules.append(rule)
    return rules


def _param_entry(p: Param, arg: int) -> dict[str, Any]:
    entry: dict[str, Any] = {"arg": arg, "field": p.field, "decode": p.decode}
    if p.unit:
        entry["unit"] = p.unit
    return entry


def _constructor_reads(
    m: Member,
    members: list[Member],
    text: str,
    made: str,
    c: Configurable,
    defaults: dict[str, dict[str, object]],
    release: str,
) -> dict[str, Any] | None:
    """What a configuring constructor fixes: per setter, a value (the core's default, or the
    literal it passes), a position (it passes its own parameter), or nothing (unread / can be
    changed later through the class)."""
    new = re.search(rf"this\.(\w+)\s*=\s*new\s+(?:{made})\s*\(\s*\)", m.body)
    if new is None:
        return None
    var = new.group(1)
    public = [o for o in members if o.cls == m.cls and o.name != "<init>"]
    changeable = {
        call for o in public for call in re.findall(rf"this\.{var}\.(set\w+)\s*\(", o.body)
    }
    configurable_later = "setConfig" in changeable
    own = {name: i + 1 for i, (_, name) in enumerate(m.params)}
    constants = _constants(text)
    values: dict[str, object] = {s.method: defaults[s.method][release] for s in c.setters}
    explicit: set[str] = set()
    positions: dict[str, int] = {}
    for call in re.finditer(rf"this\.{var}\.(set\w+)\s*\(", m.body):
        method = call.group(1)
        if method not in values:
            continue
        args = _call_args(m.body[call.start() :], f"this.{var}.{method}")
        if args is None or len(args) != 1:
            values[method] = None
            continue
        explicit.add(method)
        if args[0] in own:
            positions[method] = own[args[0]]
            values[method] = None
        else:
            values[method] = _java_value(args[0], constants)
    fixed = {
        method: value
        for method, value in values.items()
        if value is not None
        and method not in changeable
        and (method in explicit or not configurable_later)
    }
    return {"fixed": fixed, "positions": positions}


def _constructor_rule(
    c: Configurable, cls: str, simple: str, arity: int, read: dict[str, Any], seen: list[str]
) -> dict[str, Any] | None:
    setters = {s.method: s for s in c.setters}
    rule: dict[str, Any] = {"implies": {}, "implies_units": {}, "param": []}
    for method, value in sorted(read["fixed"].items()):
        for p in setters[method].params:
            decoded = _decoded(p, value)
            if decoded is None:
                continue
            if p.field == "algorithm":
                rule["algorithm"] = str(decoded)
            else:
                rule["implies"][p.field] = str(decoded)
                if p.unit:
                    rule["implies_units"][p.field] = p.unit
    for method, position in sorted(read["positions"].items()):
        rule["param"] += [_param_entry(p, position) for p in setters[method].params]
    if not (rule["implies"] or rule["param"] or "algorithm" in rule):
        return None
    for key in ("implies", "implies_units", "param"):
        if not rule[key]:
            del rule[key]
    rule.update({
        "id": f"lib.{c.library}.{simple}.init.{arity}", "symbols": [f"{cls}.<init>"],
        "arity": arity, "operation": c.operation,
        "note": f"{c.library} {', '.join(seen)}: read from the constructor's body and the "
                f"{c.core.rsplit('/', 1)[1]} defaults; values a public method can change later "
                "are not implied",
    })  # fmt: skip
    return rule


# --------------------------------------------------------------------------- Tink
#
# `KeyTemplates.get("AES256_GCM")`, `KeysetHandle.generateEntryFromParametersName(...)` look the
# name up in the registry each key manager fills from its `namedParameters()`
# (`result.put("AES256_GCM", PredefinedAeadParameters.AES256_GCM)`), and
# `KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM)` takes the constant itself.
# The generator follows each name to its parameters builder (`AesGcmParameters.builder()
# .setKeySizeBytes(32).setIvSizeBytes(12).setTagSizeBytes(16)...`) and reads the builder's
# literal values. What a parameters class is (AES-GCM, ECDSA, ...) is the one table here; each
# entry carries the JCA string or class in Tink's own primitives that shows it, which must be
# in every vendored release.


@dataclass(frozen=True)
class TinkClass:
    algorithm: str
    fixed: tuple[tuple[str, str], ...]  # (field, value) the class fixes: AES-GCM's mode
    evidence: str  # in Tink's primitives (subtle/, aead/internal/, mac/internal/)


TINK = "com/google/crypto/tink/"
_GCM = r'getInstance\("AES/GCM/NoPadding"'
_CTR = r'"AES/CTR/NoPadding"'
_CMAC = r"AES/ECB/NOPADDING|AES/ECB/NoPadding"
TINK_CLASSES: dict[str, TinkClass] = {
    "AesGcmParameters": TinkClass("AES", (("mode", "GCM"),), _GCM),
    "AesGcmHkdfStreamingParameters": TinkClass("AES", (("mode", "GCM"),), _GCM),
    "AesEaxParameters": TinkClass("AES", (("mode", "EAX"),), r"class AesEaxJce\b"),
    "AesCtrHmacAeadParameters": TinkClass("AES", (("mode", "CTR"),), _CTR),
    "AesCtrHmacStreamingParameters": TinkClass("AES", (("mode", "CTR"),), _CTR),
    "ChaCha20Poly1305Parameters": TinkClass("ChaCha20-Poly1305", (), r'"ChaCha20-Poly1305"'),
    "XChaCha20Poly1305Parameters": TinkClass("XChaCha20-Poly1305", (), r"class XChaCha20Poly1305"),
    "AesSivParameters": TinkClass("AES-SIV", (), r"class AesSiv\b"),
    "AesCmacParameters": TinkClass("CMAC", (), _CMAC),
    "AesCmacPrfParameters": TinkClass("CMAC", (), _CMAC),
    "HmacParameters": TinkClass("HMAC", (), r"class PrfHmacJce\b"),
    "HmacPrfParameters": TinkClass("HMAC", (), r"class PrfHmacJce\b"),
    "HkdfPrfParameters": TinkClass("HKDF", (), r"class Hkdf\b"),
    "EcdsaParameters": TinkClass("ECDSA", (), r"withECDSA"),
    "Ed25519Parameters": TinkClass("Ed25519", (), r"class Ed25519Sign\b"),
    "RsaSsaPkcs1Parameters": TinkClass("RSA", (("padding", "PKCS1v15"),), r'\+ "withRSA"'),
    "RsaSsaPssParameters": TinkClass("RSA", (("padding", "PSS"),), r'withRSA/PSS|"RSASSA-PSS"'),
}  # fmt: skip

# Builder setter -> (field, how its argument reads, priority among setters of one field). The
# setters' own names say the unit; a derived AES key beats the input key material it comes from.
_TINK_SETTERS: dict[str, tuple[str, str, int]] = {
    "setKeySizeBytes": ("key_size", "bytes_to_bits", 1),
    "setAesKeySizeBytes": ("key_size", "bytes_to_bits", 2),
    "setDerivedKeySizeBytes": ("key_size", "bytes_to_bits", 3),
    "setDerivedAesGcmKeySizeBytes": ("key_size", "bytes_to_bits", 3),
    "setModulusSizeBits": ("key_size", "int", 1),
    "setTagSizeBytes": ("tag_size", "int", 1),
    "setHmacTagSizeBytes": ("tag_size", "int", 1),
    "setIvSizeBytes": ("nonce_size", "int", 1),
    "setSaltLengthBytes": ("salt_size", "int", 1),
    "setHashType": ("hash_algorithm", "hash", 1),
    "setHmacHashType": ("hash_algorithm", "hash", 1),
    "setSigHashType": ("hash_algorithm", "hash", 1),
    "setCurveType": ("curve", "curve", 1),
}
TINK_FIELDS: tuple[tuple[str, str], ...] = (  # (field, unit) the Tink rules read
    ("algorithm", ""), ("key_size", "bits"), ("mode", ""), ("padding", ""),
    ("hash_algorithm", ""), ("curve", ""), ("tag_size", "bytes"), ("nonce_size", "bytes"),
    ("salt_size", "bytes"),
)  # fmt: skip


def _statement(text: str, start: int) -> str:
    """`text` from `start` to the first `;` outside parentheses."""
    depth = 0
    for i in range(start, len(text)):
        depth += {"(": 1, ")": -1, "{": 1, "}": -1}.get(text[i], 0)
        if text[i] == ";" and depth == 0:
            return text[start:i]
    return text[start:]


def _chain(expr: str) -> tuple[str, list[tuple[str, str]]] | None:
    """`X.builder().setA(1).setB(Y.Z).build()` -> ("X", [("setA", "1"), ("setB", "Y.Z"),
    ("build", "")]); `X.create(...)` -> ("X", []). Calls nested inside an argument are not the
    chain's."""
    m = re.match(r"\s*(\w+)\s*\.\s*(builder|create)\s*\(", expr)
    if m is None:
        return None
    if m.group(2) == "create":
        return m.group(1), []
    calls: list[tuple[str, str]] = []
    rest, name = expr[m.end() - 1 :], ""
    while True:
        depth, end = 0, -1
        for i, ch in enumerate(rest):
            depth += {"(": 1, ")": -1}.get(ch, 0)
            if depth == 0:
                end = i
                break
        if end < 0:
            return None
        if name:
            calls.append((name, rest[1:end]))
        rest = rest[end + 1 :]
        following = re.match(r"\s*\.\s*(\w+)\s*\(", rest)
        if following is None:
            return m.group(1), calls
        name, rest = following.group(1), rest[following.end() - 1 :]


def _tink_expr(
    expr: str, files: dict[str, str], depth: int = 0
) -> tuple[str, list[tuple[str, str]]] | None:
    """A parameters expression -> its class and builder calls, through `exceptionIsBug(() ->
    ...)` and `Predefined*Parameters.NAME` constants."""
    e = expr.strip()
    if (lam := re.fullmatch(r"exceptionIsBug\(\s*\(\)\s*->\s*(.*)\)", e, re.S)) is not None:
        e = lam.group(1).strip()
    if (ref := re.fullmatch(r"(\w+Parameters)\.(\w+)", e)) is not None and depth < 3:
        cls = next((c for c in files if c.endswith("/" + ref.group(1))), None)
        if cls is None:
            return None
        found = _predefined(files[cls]).get(ref.group(2))
        return _tink_expr(found, files, depth + 1) if found is not None else None
    return _chain(e)


def _predefined(text: str) -> dict[str, str]:
    """A Predefined*Parameters class's constants, name -> initializer text."""
    out = {}
    for m in re.finditer(r"public\s+static\s+final\s+\w+\s+(\w+)\s*=", text):
        out[m.group(1)] = _statement(text, m.end())
    return out


def _tink_fields(cls: str, calls: list[tuple[str, str]]) -> dict[str, object] | None:
    known = TINK_CLASSES.get(cls)
    if known is None:
        return None
    out: dict[str, object] = {"algorithm": known.algorithm, **dict(known.fixed)}
    priority: dict[str, int] = {}
    for setter, arg in calls:
        if setter not in _TINK_SETTERS:
            continue
        field, kind, rank = _TINK_SETTERS[setter]
        value: object = None
        literal = _literal(arg)
        name = arg.strip().rsplit(".", 1)[-1]
        if kind in ("int", "bytes_to_bits") and isinstance(literal, int):
            value = literal * 8 if kind == "bytes_to_bits" else literal
        elif kind == "hash" and re.fullmatch(r"SHA\d+", name):
            value = jca_hash([{"str": f"Hmac{name}"}], None)[0]  # the scanner's own spelling
        elif kind == "curve" and (p := re.fullmatch(r"NIST_P(\d+)", name)):
            value = f"P-{p.group(1)}"
        if value is not None and rank >= priority.get(field, 0):
            out[field] = value
            priority[field] = rank
    return out


def _tink_tables(
    releases: dict[str, tuple[dict[str, str], list[Member]]],
) -> tuple[dict[str, dict[str, object]], dict[str, dict[str, object]]]:
    """(template name -> fields, `Predefined*Parameters.NAME` symbol -> fields), the same in
    every release that has it."""
    names: dict[str, dict[str, object]] = {}
    constants: dict[str, dict[str, object]] = {}
    for release, (files, _) in releases.items():
        primitives = "\n".join(
            t for c, t in files.items()
            if c.startswith((TINK + "subtle/", TINK + "aead/internal/", TINK + "mac/internal/"))
        )  # fmt: skip
        for cls, known in TINK_CLASSES.items():
            if not re.search(known.evidence, primitives):
                raise ValueError(f"{release}: {cls} evidence {known.evidence!r} not found")
        for cls, text in files.items():
            if cls.rsplit("/", 1)[1].startswith("Predefined") and cls.endswith("Parameters"):
                for name, init in _predefined(text).items():
                    read = _tink_expr(init, files)
                    fields = _tink_fields(*read) if read else None
                    if fields:
                        _agree(constants, f"{cls}.{name}", fields, release)
            if not cls.endswith("KeyManager"):
                continue
            m = re.search(r"namedParameters\(\)[^{;]*\{", text)
            if m is None:
                continue
            body = _body(text, m.end() - 1)
            for put in re.finditer(r"result\.put\(", body):
                args = _call_args(body[put.start() :], "result.put")
                if not args or len(args) != 2 or not re.fullmatch(r'"\w+"', args[0]):
                    continue
                read = _tink_expr(args[1], files)
                fields = _tink_fields(*read) if read else None
                if fields:
                    _agree(names, args[0].strip('"'), fields, release)
    return names, constants


def _agree(
    table: dict[str, dict[str, object]], key: str, fields: dict[str, object], release: str
) -> None:
    if table.setdefault(key, fields) != fields:
        raise ValueError(f"{key}: {fields} in {release}, {table[key]} elsewhere")


def _tink_rules(releases: dict[str, tuple[dict[str, str], list[Member]]]) -> list[dict[str, Any]]:
    """The calls that take a template name or a Predefined constant, checked against each
    release's declarations and bodies."""
    calls = (  # (class, method, the declared parameter it reads, evidence in its body)
        ("KeyTemplates", "get", ("String", "name"),
         r"ParametersRegistry\.globalInstance\(\)\.get\(name\)"),
        ("KeysetHandle", "generateEntryFromParametersName", ("String", "parametersName"),
         r"ParametersRegistry\.globalInstance\(\)\.get\(parametersName\)"),
        ("KeysetHandle", "generateEntryFromParameters", ("Parameters", "parameters"), ""),
        ("KeysetHandle", "generateNew", ("Parameters", "parameters"), ""),
    )  # fmt: skip
    rules = []
    for simple, method, (type_name, param), evidence in calls:
        cls = TINK + simple
        for release, (_, members) in releases.items():
            found = [
                m for m in members
                if m.cls == cls and m.name == method and m.params[:1] == ((type_name, param),)
            ]  # fmt: skip
            if not found or (evidence and not any(re.search(evidence, m.body) for m in found)):
                raise ValueError(f"{release}: {simple}.{method}({type_name} {param}) not read")
        rules.append({
            "id": f"lib.tink.{simple}.{method}", "symbols": [f"{cls}.{method}"],
            "param": [
                {"arg": 1, "field": f, "decode": f"tink_{f}", **({"unit": u} if u else {})}
                for f, u in TINK_FIELDS
            ],
            "note": f"tink {', '.join(sorted(releases))}: the named template / Predefined "
                    "constant's builder values (jvm_lib_tables_generated.json)",
        })  # fmt: skip
    return rules


def render(rules: list[dict[str, Any]]) -> str:
    lines = ["# GENERATED by scripts/generate_jvm_param_rules_libs.py from vendor/*-sources (the",
             "# libraries' own declarations and code; dossier 0033). Do not edit.", ""]  # fmt: skip
    keys = (
        "algorithm",
        "operation",
        "symbols",
        "arity",
        "when",
        "implies",
        "implies_units",
        "note",
    )
    for rule in rules:
        lines += ["[[rule]]", f"id = {base._toml_value(rule['id'])}", 'origin = "library-sources"']
        lines += [
            f"{k} = {base._toml_value(rule[k])}" for k in keys if rule.get(k) not in (None, "")
        ]
        for p in rule.get("param", []):
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def build() -> tuple[str, str]:
    rules: list[dict[str, Any]] = []
    tables: dict[str, str] = {}
    tink: dict[str, Any] = {}
    libraries = {s.library for s in SPECS} | {c.library for c in CONFIGURABLES} | {"tink"}
    for library in sorted(libraries):
        root = base._latest(f"{library}-sources")
        releases = {d.name: read_members((d / "sources.java").read_text(encoding="utf-8"))
                    for d in sorted(root.iterdir()) if (d / "sources.java").is_file()}  # fmt: skip
        for spec in (s for s in SPECS if s.library == library):
            rules += _rules_for(spec, releases, tables)
        for c in (c for c in CONFIGURABLES if c.library == library):
            rules += _configurable_rules(c, releases)
        if library == "tink":
            names, constants = _tink_tables(releases)
            tink = {
                "names": dict(sorted(names.items())),
                "constants": dict(sorted(constants.items())),
            }
            rules += _tink_rules(releases)
    table_text = json.dumps(
        {
            "_generated_by": "scripts/generate_jvm_param_rules_libs.py (dossier 0033)",
            "enum_strings": dict(sorted(tables.items())),
            "tink": tink,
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
