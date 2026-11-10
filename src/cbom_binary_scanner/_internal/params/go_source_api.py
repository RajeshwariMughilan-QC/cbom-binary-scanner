"""Function signatures and types read from vendored Go source (`vendor/go-thirdparty-crypto`).

Go modules outside the standard library (golang.org/x/crypto, the JWT libraries) have no
`api/go1*.txt` listing, so `params/validate.py` cannot check rules naming them against
`go_api.py`. This reads the vendored files that declare the ruled functions and adds them to a
`GoApi` in the listing's own form, so the same checks apply:

    func Key(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte

becomes `golang.org/x/crypto/argon2.Key` with parameters
`([]uint8, []uint8, uint32, uint32, uint8, uint32)`: names dropped, a shared type repeated,
`byte`/`rune` spelled `uint8`/`int32` as the listings do. Results are not needed and not read.

The snapshot is laid out like Go's module cache, `<module>@<version>/<package dir>/<file>.go`,
so each file's import path comes from its location. Never used at scan time.

Unexported functions are read too: an inlined exported call leaves only its unexported worker
(`argon2.IDKey` is `argon2.deriveKey(argon2id, ...)` in the binary), and a rule may name it.
Each declared type's kind (`interface`, `struct`, or the underlying type) and each struct's
fields are recorded as the listing records them, for struct rules and argument layouts.
"""

from __future__ import annotations

import re
from pathlib import Path

from cbom_binary_scanner._internal.params.go_api import GoApi, GoFunc, split_params

_DECL = re.compile(
    r"^func (?:\((?P<recv>[^)]*)\) )?(?P<name>[A-Za-z_]\w*)(?P<tparams>\[[^\]]*\])?\(", re.MULTILINE
)
_TYPE_DECL = re.compile(
    r"^type (?P<name>[A-Za-z_]\w*)(?:\[[^\]]*\])? (?:= )?(?P<kind>interface|struct|\S+)",
    re.MULTILINE,
)
_FIELD_LINE = re.compile(r"^(?P<names>\w+(?:\s*,\s*\w+)*)\s+(?P<type>[^`]+?)\s*(?:`.*)?$")
_LINE_COMMENT = re.compile(r"//[^\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_NAMED = re.compile(r"^(?P<name>[A-Za-z_]\w*)\s+(?P<type>\S.*)$", re.DOTALL)
# A parameter written `chan int` or `map[...]...` is a type, not `name type`.
_TYPE_KEYWORDS = frozenset({"chan", "func", "map", "struct", "interface"})


def _closing(text: str, open_at: int) -> int:
    """Index of the parenthesis closing the one at `open_at`."""
    depth = 0
    for i in range(open_at, len(text)):
        depth += text[i] == "("
        depth -= text[i] == ")"
        if depth == 0:
            return i
    raise ValueError("unbalanced parentheses")


def _spelled_as_listing(go_type: str) -> str:
    go_type = " ".join(go_type.split())
    go_type = re.sub(r"\bbyte\b", "uint8", go_type)
    return re.sub(r"\brune\b", "int32", go_type)


def parameter_types(params: str) -> tuple[str, ...]:
    """`a, b []byte, n int` -> `([]uint8, []uint8, int)`; unnamed lists are kept as they are."""
    items = split_params(params)
    parsed = [_NAMED.match(item) for item in items]
    named = any(m and m.group("name") not in _TYPE_KEYWORDS for m in parsed)
    if not named:
        return tuple(_spelled_as_listing(item) for item in items)
    types: list[str] = []
    following = ""  # `a, b []byte`: a bare name takes the type written after it
    for item, m in zip(reversed(items), reversed(parsed), strict=True):
        if m is not None:
            following = m.group("type")
        elif not following:
            raise ValueError(f"parameter {item!r} has no type")
        types.append(_spelled_as_listing(following))
    return tuple(reversed(types))


def _package_of(path: Path, root: Path) -> tuple[str, str]:
    """(import path, module@version) from `<module>@<version>/<dir>/<file>.go`."""
    parts = path.relative_to(root).parts
    at = next(i for i, part in enumerate(parts) if "@" in part)
    module, _, version = parts[at].partition("@")
    package = "/".join((*parts[:at], module, *parts[at + 1 : -1]))
    return package, f"{'/'.join((*parts[:at], module))}@{version}"


def read_go_source(source: str, package: str, since: str) -> list[GoFunc]:
    """The functions and methods declared in one Go file."""
    text = _BLOCK_COMMENT.sub("", _LINE_COMMENT.sub("", source))
    funcs = []
    for m in _DECL.finditer(text):
        open_at = m.end() - 1
        params = text[open_at + 1 : _closing(text, open_at)]
        receiver = ""
        if m.group("recv"):
            receiver = m.group("recv").split()[-1]
            receiver = re.sub(r"\[.*\]$", "", receiver)  # a generic receiver's type parameters
        funcs.append(
            GoFunc(
                package,
                m.group("name"),
                receiver,
                parameter_types(params),
                m.group("tparams") is not None,
                since,
            )
        )
    return funcs


def read_go_types(source: str) -> tuple[dict[str, str], dict[tuple[str, str], str]]:
    """The types declared in one Go file: name -> kind, and (struct, field) -> field type."""
    text = _BLOCK_COMMENT.sub("", _LINE_COMMENT.sub("", source))
    kinds: dict[str, str] = {}
    fields: dict[tuple[str, str], str] = {}
    for m in _TYPE_DECL.finditer(text):
        kinds[m.group("name")] = m.group("kind")
        if m.group("kind") != "struct":
            continue
        open_at = text.index("{", m.end())
        depth, close_at = 0, open_at
        for close_at in range(open_at, len(text)):
            depth += text[close_at] == "{"
            depth -= text[close_at] == "}"
            if depth == 0:
                break
        for line in text[open_at + 1 : close_at].splitlines():
            if (fm := _FIELD_LINE.match(line.strip())) is not None:
                for name in fm.group("names").split(","):
                    fields[(m.group("name"), name.strip())] = _spelled_as_listing(fm.group("type"))
    return kinds, fields


def add_go_source(api: GoApi, snapshot: Path) -> GoApi:
    """Add every function and type declared under `snapshot` (test files skipped) to `api`."""
    for path in sorted(snapshot.rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        package, since = _package_of(path, snapshot)
        api.packages.add(package)
        source = path.read_text(encoding="utf-8")
        for func in read_go_source(source, package, since):
            api.funcs.setdefault(func.symbol, func)
        kinds, fields = read_go_types(source)
        for name, kind in kinds.items():
            api.type_kinds.setdefault((package, name), kind)
        for (struct, name), go_type in fields.items():
            api.struct_fields.setdefault((package, struct, name), go_type)
    return api
