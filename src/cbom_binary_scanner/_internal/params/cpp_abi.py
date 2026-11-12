"""C++ calls for the parameter rules (dossier 0031): qualified names and the word layout.

Two things separate a C++ call from a C one in the engine's facts:

1. **The name.** `callee` is the function's own name (`create`), shared by many classes; the
   engine adds `qname` (`Botan::Cipher_Mode::create`) and `sig` (the demangled prototype). An
   import table spells it mangled (`_ZN5Botan11Cipher_Mode6createE...`): `itanium_qualified`
   reads the nested name out of it, so the scanner knows a binary imports a C++ crypto API.
2. **The arguments are machine words.** A member or constructor has `this` first; a by-value
   class return adds a hidden result pointer before everything (x86-64 `rdi`, aarch64 `x8` --
   Ghidra lists it as the first input on both, measured); a `std::string_view` is two words, the
   length and then the data pointer. `cpp_arguments` regroups the words into the declared
   parameters (1-based, `this` excluded) when the word count matches the prototype exactly or
   with one hidden result pointer; any other count is left unread -- a word shifted into the wrong
   parameter would be reported as its value (the rule Go follows, `apply.go_arguments`).
"""

from __future__ import annotations

import re

Value = dict[str, object]

_SOURCE_NAME = re.compile(r"(\d+)")


def itanium_qualified(mangled: str) -> str | None:
    """`_ZN5Botan11Cipher_Mode6createESt17basic_string_view...` -> `Botan::Cipher_Mode::create`;
    constructors / destructors as `Class::Class` / `Class::~Class`. None for anything that is not
    a nested name this reader can follow (templates, substitutions): the scanner then simply does
    not recognise that import -- nothing is guessed."""
    name = mangled.split("@", 1)[0]
    if name.startswith("__Z"):  # Mach-O
        name = name[1:]
    if not name.startswith("_ZN"):
        return None
    i = 3
    while i < len(name) and name[i] in "rVKRO":  # cv- and ref-qualifiers of a member function
        i += 1
    parts: list[str] = []
    if name.startswith("St", i):
        parts.append("std")
        i += 2
    while i < len(name) and name[i] != "E":
        m = _SOURCE_NAME.match(name, i)
        if m is not None:
            n = int(m.group(1))
            start = m.end()
            parts.append(name[start : start + n])
            i = start + n
        elif name[i] == "C" and i + 1 < len(name) and name[i + 1] in "123" and parts:
            parts.append(parts[-1])
            i += 2
        elif name[i] == "D" and i + 1 < len(name) and name[i + 1] in "012" and parts:
            parts.append("~" + parts[-1])
            i += 2
        else:
            return None  # a template argument list, a substitution, an operator: not followed
    if i >= len(name) or len(parts) < 2:
        return None
    return "::".join(parts)


_PARAMS = re.compile(r"\((.*)\)\s*$")


def _params(sig: str) -> list[tuple[str, str]] | None:
    """`undefined create(basic_string_view param_1, Cipher_Dir param_2)` -> [(type, name)], with
    `this` when the prototype lists it."""
    m = _PARAMS.search(sig)
    if m is None:
        return None
    inside = m.group(1).strip()
    if inside in ("", "void"):
        return []
    depth, part, parts = 0, "", []
    for ch in inside:
        depth += ch == "<"
        depth -= ch == ">"
        if ch == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += ch
    parts.append(part)
    out = []
    for p in (p.strip() for p in parts if p.strip()):
        type_name, _, name = p.rpartition(" ")
        out.append((type_name.strip(), name))
    return out


def _words(type_name: str) -> int:
    """Machine words a parameter of this type takes (Itanium ABI, LP64): a `std::string_view`
    (or Qt's `QByteArrayView` / `QStringView`) by value is two; a pointer, reference, integer
    or enum one."""
    two = re.match(r"(std::)?basic_string_view\b|QByteArrayView\b|QStringView\b", type_name)
    return 2 if two and "*" not in type_name and "&" not in type_name else 1


def cpp_arguments(fact: dict[str, object]) -> dict[str, object]:
    """A fact with `qname` / `sig` -> `callee` = the qualified name, `args` = one list per declared
    parameter (`this` dropped, a string_view's length and data merged), `words` = the engine's own
    list. Facts without `qname`, or whose word count does not fit the prototype, are returned
    with only the name changed and every argument unread."""
    qname, sig, args = fact.get("qname"), fact.get("sig"), fact.get("args")
    if not isinstance(qname, str) or not isinstance(sig, str) or not isinstance(args, list):
        return fact
    out = {**fact, "callee": qname, "words": args}
    params = _params(sig)
    if params is None:
        return {**out, "args": []}
    has_this = bool(params) and params[0][1] == "this"
    declared = [t for t, _ in (params[1:] if has_this else params)]
    sizes = [1] * has_this + [_words(t) for t in declared]
    total = sum(sizes)
    cls, _, func = qname.rpartition("::")
    constructor = has_this and cls.rpartition("::")[2] == func
    if len(args) == total + 1:  # the hidden result pointer
        words = args[1:]
    elif len(args) == total:
        words = args
    elif constructor and len(args) < total:
        # A constructor has no hidden result pointer: when Ghidra lists fewer words (it takes
        # the count from the prototype, a string_view counted once), they are the first words
        # in order -- the parameters wholly inside them are read, the rest left unread.
        words = args
    else:
        return {**out, "args": [[] for _ in declared]}
    words = words[1:] if has_this else words
    regrouped: list[list[Value]] = []
    at = 0
    for t in declared:
        n = _words(t)
        part = words[at : at + n]
        at += n
        if len(part) < n:
            regrouped.append([])  # beyond the words the engine listed
        elif n == 2:  # length, then data
            lengths = [{"len": v["int"]} for v in part[0] if isinstance(v.get("int"), int)]
            regrouped.append(list(part[1]) + lengths)
        else:
            regrouped.append(list(part[0]))
    return {**out, "args": regrouped}
