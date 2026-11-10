"""Generate the CPython bytecode tables the Python reader uses (dossier 0024, section 3.1).

Inputs (CPython, PSF-2.0; pinned tags below, one directory per tag under `--source`):
  <tag>/Lib/opcode.py                              every line: the opcode names and numbers,
      `HAVE_ARGUMENT`, `EXTENDED_ARG`, the `hasconst` / `hasname` / `hasjrel` / `hasjabs` /
      `haslocal` / `hasfree` lists (up to 3.12), `_cache_format` (3.11+: inline cache sizes),
      `_specializations` (3.11-3.12).
  <tag>/Include/opcode.h                           3.0-3.12: cross-check of the numbers; 3.11 and
      3.12: the numbers of the specialised instructions (not in opcode.py).
  <tag>/Lib/_opcode_metadata.py                    3.13+: `opmap`, `_specializations`,
      `_specialized_opmap`, `HAVE_ARGUMENT`.
  <tag>/Include/internal/pycore_opcode_metadata.h  3.13+: each opcode's `HAS_*_FLAG`s (what
      `hasconst` etc. read from the C module from 3.13 on).
  v3.12.16/Lib/importlib/_bootstrap_external.py    the magic-number history up to 3.12;
  main@<commit>/Include/internal/pycore_magic_number.h   the same history continued (3.13+);
      where both list a number they must agree.

Opcode modules are read with `ast` (the module-level `def_op(...)` / `name_op(...)` / list
`append(...)` statements and literal assignments); nothing fetched is executed.

Output: src/cbom_binary_scanner/_internal/python/tables_generated.py

    python scripts/generate_python_tables.py --fetch DIR          # download the pinned files
    python scripts/generate_python_tables.py --source DIR         # write
    python scripts/generate_python_tables.py --source DIR --check # exit 1 if stale
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "src" / "cbom_binary_scanner" / "_internal" / "python" / "tables_generated.py"
VENDOR = ROOT / "vendor" / "cpython-bytecode-tables"  # <date>/<tag>/<path>, once vendored

# The last release of every 3.x line (git ls-remote, 2026-11-09).
TAGS: dict[tuple[int, int], str] = {
    (3, 0): "v3.0.1",
    (3, 1): "v3.1.5",
    (3, 2): "v3.2.6",
    (3, 3): "v3.3.7",
    (3, 4): "v3.4.10",
    (3, 5): "v3.5.10",
    (3, 6): "v3.6.15",
    (3, 7): "v3.7.17",
    (3, 8): "v3.8.20",
    (3, 9): "v3.9.25",
    (3, 10): "v3.10.22",
    (3, 11): "v3.11.18",
    (3, 12): "v3.12.16",
    (3, 13): "v3.13.18",
    (3, 14): "v3.14.10",
    (3, 15): "v3.15.2",
}
MAIN_COMMIT = "3dee86d70560329437c2e774a1a89a3c57b14119"  # cpython main, 2026-11-09 (3.16a1)
HISTORY_TAG = "v3.12.16"
BOOTSTRAP = "Lib/importlib/_bootstrap_external.py"
MAGIC_H = "Include/internal/pycore_magic_number.h"
OPCODE_PY = "Lib/opcode.py"
OPCODE_H = "Include/opcode.h"
METADATA_PY = "Lib/_opcode_metadata.py"
METADATA_H = "Include/internal/pycore_opcode_metadata.h"
RAW = "https://raw.githubusercontent.com/python/cpython"

_LISTS = {
    "hasconst": "c",
    "hasname": "n",
    "hasjrel": "j",
    "hasjabs": "a",
    "haslocal": "l",
    "hasfree": "f",
}
_FLAGS = {
    "HAS_ARG_FLAG": "x",  # 3.13+: `dis` reads an argument only for these (not `>= HAVE_ARGUMENT`)
    "HAS_CONST_FLAG": "c",
    "HAS_NAME_FLAG": "n",
    "HAS_JUMP_FLAG": "j",
    "HAS_LOCAL_FLAG": "l",
    "HAS_FREE_FLAG": "f",
}
_OP_FUNCS = {"def_op": "", "name_op": "n", "jrel_op": "j", "jabs_op": "a"}

Opcode = tuple[int, str, int]  # number, argument kinds, inline cache entries


def files_for(version: tuple[int, int]) -> list[str]:
    if version >= (3, 13):
        return [OPCODE_PY, METADATA_PY, METADATA_H]
    return [OPCODE_PY, OPCODE_H]


def fetch(dest: Path) -> None:
    """Download every pinned input into `dest/<tag>/<path>` (urllib, https only)."""
    wanted = [(TAGS[v], p) for v in sorted(TAGS) for p in files_for(v)]
    wanted += [(HISTORY_TAG, BOOTSTRAP), (MAIN_COMMIT, MAGIC_H), (MAIN_COMMIT, "LICENSE")]
    for ref, path in wanted:
        target = dest / ref / path
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        url = f"{RAW}/{ref}/{path}"
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - fixed https URL
            target.write_bytes(response.read())
        print(f"fetched {ref}/{path}")


def default_source() -> Path:
    """The newest vendored snapshot (`vendor/cpython-bytecode-tables/<date>`), if any."""
    dated = sorted(p for p in VENDOR.iterdir() if p.is_dir()) if VENDOR.is_dir() else []
    return dated[-1] if dated else VENDOR


# --- magic numbers -----------------------------------------------------------------------------

_MAGIC_LINE = re.compile(r"Python\s+(\d[\w.]*?):?\s+(\d{4,5})\b")
_CONTINUATION = re.compile(r"^\s*#?\s+(\d{4,5})\s+\(")


def _version_of(text: str) -> tuple[int, int]:
    if text == "3000":
        return (3, 0)
    match = re.match(r"(\d+)\.(\d+)", text)
    if match is None:
        raise ValueError(f"unparsable version {text!r}")
    return (int(match.group(1)), int(match.group(2)))


def parse_magic_history(text: str) -> dict[int, tuple[int, int]]:
    """`Python 3.12a1 3500 (...)` lines, and the `3000` block's bare continuation lines."""
    out: dict[int, tuple[int, int]] = {}
    current: tuple[int, int] | None = None
    for line in text.splitlines():
        match = _MAGIC_LINE.search(line)
        if match is not None:
            current = _version_of(match.group(1))
            magic = int(match.group(2))
        elif current is not None and (cont := _CONTINUATION.match(line)) is not None:
            magic = int(cont.group(1))
        else:
            continue
        previous = out.setdefault(magic, current)
        if previous != current:
            raise ValueError(f"magic {magic}: {previous} and {current}")
    return out


def magic_table(source: Path) -> dict[int, tuple[int, int]]:
    old = parse_magic_history((source / HISTORY_TAG / BOOTSTRAP).read_text(encoding="utf-8"))
    new = parse_magic_history((source / MAIN_COMMIT / MAGIC_H).read_text(encoding="utf-8"))
    for magic in old.keys() & new.keys():
        if old[magic] != new[magic]:
            raise ValueError(f"magic {magic}: {old[magic]} in {HISTORY_TAG}, {new[magic]} in main")
    merged = {**old, **new}
    for version in TAGS:
        if not any(v == version for v in merged.values()):
            raise ValueError(f"no magic number for {version}")
    return dict(sorted(merged.items()))


# --- opcode tables -----------------------------------------------------------------------------


class _Unwrap(ast.NodeTransformer):
    """3.15+ writes `frozendict({...})`: read as the dict inside."""

    def visit_Call(self, node: ast.Call) -> ast.AST:
        if not (isinstance(node.func, ast.Name) and node.func.id == "frozendict"):
            return node
        if len(node.args) == 1 and not node.keywords:
            inner: ast.AST = self.visit(node.args[0])
            return inner
        if not node.args and all(k.arg is not None for k in node.keywords):
            keys: list[ast.expr | None] = [ast.Constant(k.arg) for k in node.keywords]
            values = [self.visit(k.value) for k in node.keywords]
            return ast.Dict(keys=keys, values=values)
        return node


def _literal(node: ast.expr) -> object:
    return ast.literal_eval(_Unwrap().visit(node))


def _int(node: ast.expr) -> int:
    value = _literal(node)
    if not isinstance(value, int):
        raise ValueError(f"expected an int, got {value!r}")
    return value


def _cache_entries(cache_format: object) -> dict[str, int]:
    if not isinstance(cache_format, dict):
        raise ValueError("_cache_format is not a dict")
    out: dict[str, int] = {}
    for name, fields in cache_format.items():
        if not isinstance(name, str) or not isinstance(fields, dict):
            raise ValueError("bad _cache_format entry")
        size = sum(v for v in fields.values() if isinstance(v, int))
        if size:
            out[name] = size
    return out


def _specializations(value: object) -> dict[str, str]:
    """`{"LOAD_ATTR": ["LOAD_ATTR_SLOT", ...]}` -> specialised name -> its base."""
    if not isinstance(value, dict):
        raise ValueError("_specializations is not a dict")
    out: dict[str, str] = {}
    for base, family in value.items():
        if not isinstance(base, str) or not isinstance(family, (list, tuple)):
            raise ValueError("bad _specializations entry")
        for name in family:
            out[str(name)] = base
    return out


def _header_defines(text: str) -> dict[str, int]:
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"^#define\s+([A-Z][A-Z0-9_]*)\s+(\d+)\s*$", text, re.M)
    }


class VersionTable:
    def __init__(self) -> None:
        self.opmap: dict[str, int] = {}
        self.kinds: dict[int, set[str]] = {}
        self.have_argument = -1
        self.extended_arg = -1
        self.caches: dict[str, int] = {}
        self.specialized: dict[str, tuple[int, str]] = {}
        self.common: list[tuple[str, object]] = []  # LOAD_COMMON_CONSTANT operands (3.14+)

    def opcodes(self) -> dict[str, Opcode]:
        return {
            name: (num, "".join(sorted(self.kinds.get(num, set()))), self.caches.get(name, 0))
            for name, num in sorted(self.opmap.items(), key=lambda kv: kv[1])
        }


def parse_opcode_py(text: str) -> tuple[VersionTable, object, object]:
    """3.0-3.12 `Lib/opcode.py`, read statement by statement."""
    table = VersionTable()
    cache_format: object = {}
    specializations: object = {}
    for stmt in ast.parse(text).body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            func = call.func
            if isinstance(func, ast.Name) and func.id in _OP_FUNCS and len(call.args) == 2:
                name = _literal(call.args[0])
                num = _int(call.args[1])
                if not isinstance(name, str):
                    raise ValueError("opcode name is not a str")
                table.opmap[name] = num
                if _OP_FUNCS[func.id]:
                    table.kinds.setdefault(num, set()).add(_OP_FUNCS[func.id])
            elif (
                isinstance(func, ast.Attribute)
                and func.attr == "append"
                and isinstance(func.value, ast.Name)
                and func.value.id in _LISTS
            ):
                table.kinds.setdefault(_int(call.args[0]), set()).add(_LISTS[func.value.id])
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if not isinstance(target, ast.Name):
                continue
            if target.id == "HAVE_ARGUMENT":
                table.have_argument = _int(stmt.value)
            elif target.id == "EXTENDED_ARG":
                table.extended_arg = _int(stmt.value)
            elif target.id == "_cache_format":
                cache_format = _literal(stmt.value)
            elif target.id == "_specializations":
                specializations = _literal(stmt.value)
    table.kinds = {k: v for k, v in table.kinds.items() if k < 256}
    return table, cache_format, specializations


def _module_assignments(text: str) -> dict[str, object]:
    out: dict[str, object] = {}
    for stmt in ast.parse(text).body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            try:
                out[stmt.targets[0].id] = _literal(stmt.value)
            except ValueError:
                continue  # a comprehension (`_inline_cache_entries`): derived, not read
    return out


def _metadata_flags(text: str) -> dict[str, set[str]]:
    opener = re.search(r"_PyOpcode_opcode_metadata\[\d+\]\s*=\s*\{", text)
    if opener is None:
        raise ValueError("_PyOpcode_opcode_metadata table not found")
    start = opener.end()
    end = text.index("};", start)
    out: dict[str, set[str]] = {}
    for match in re.finditer(r"\[(\w+)\]\s*=\s*\{[^,]*,[^,]*,([^}]*)\}", text[start:end]):
        flags = {_FLAGS[f.strip()] for f in match.group(2).split("|") if f.strip() in _FLAGS}
        out[match.group(1)] = flags
    return out


def common_constants(text: str) -> list[tuple[str, object]]:
    """`_common_constants = [builtins.AssertionError, ..., None, "", True, False, -1]` (3.14+):
    `("builtin", name)` or `("const", value)` per index."""
    for stmt in ast.parse(text).body:
        if not (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == "_common_constants"
            and isinstance(stmt.value, ast.List)
        ):
            continue
        out: list[tuple[str, object]] = []
        for item in stmt.value.elts:
            if (
                isinstance(item, ast.Attribute)
                and isinstance(item.value, ast.Name)
                and item.value.id == "builtins"
            ):
                out.append(("builtin", item.attr))
            else:
                out.append(("const", _literal(item)))
        return out
    return []


def table_for(source: Path, version: tuple[int, int]) -> VersionTable:
    base = source / TAGS[version]
    if version >= (3, 13):
        meta = _module_assignments((base / METADATA_PY).read_text(encoding="utf-8"))
        opcode = _module_assignments((base / OPCODE_PY).read_text(encoding="utf-8"))
        table = VersionTable()
        opmap = meta["opmap"]
        spec_map = meta["_specialized_opmap"]
        have = meta["HAVE_ARGUMENT"]
        if not (isinstance(opmap, dict) and isinstance(spec_map, dict) and isinstance(have, int)):
            raise ValueError(f"{version}: unexpected _opcode_metadata.py")
        table.opmap = {str(k): int(v) for k, v in opmap.items() if int(v) < 256}
        table.have_argument = have
        table.extended_arg = table.opmap["EXTENDED_ARG"]
        flags = _metadata_flags((base / METADATA_H).read_text(encoding="utf-8"))
        for name, num in table.opmap.items():
            if flags.get(name):
                table.kinds[num] = flags[name]
        table.caches = _cache_entries(opcode.get("_cache_format", {}))
        bases = _specializations(meta["_specializations"])
        table.specialized = {str(k): (int(v), bases[str(k)]) for k, v in spec_map.items()}
        table.common = common_constants((base / OPCODE_PY).read_text(encoding="utf-8"))
        return table
    table, cache_format, specializations = parse_opcode_py(
        (base / OPCODE_PY).read_text(encoding="utf-8")
    )
    defines = _header_defines((base / OPCODE_H).read_text(encoding="latin-1"))
    for name, num in table.opmap.items():
        if name in defines and defines[name] != num:
            raise ValueError(f"{version}: {name} is {num} in opcode.py, {defines[name]} in .h")
    table.caches = _cache_entries(cache_format)
    if version >= (3, 11):
        bases = _specializations(specializations)
        for name, base_name in bases.items():
            if name not in defines:
                raise ValueError(f"{version}: specialised {name} not in opcode.h")
            table.specialized[name] = (defines[name], base_name)
    if table.have_argument < 0 or table.extended_arg < 0:
        raise ValueError(f"{version}: HAVE_ARGUMENT / EXTENDED_ARG not found")
    return table


# --- rendering ---------------------------------------------------------------------------------


def render(source: Path) -> str:
    magics = magic_table(source)
    tables = {v: table_for(source, v) for v in sorted(TAGS)}
    lines = [
        '"""CPython bytecode tables -- GENERATED, do not edit.',
        "",
        "Written by scripts/generate_python_tables.py (dossier 0024) from CPython (PSF-2.0):",
        f"the magic-number history (`Lib/importlib/_bootstrap_external.py` at {HISTORY_TAG},",
        f"`{MAGIC_H}` at main {MAIN_COMMIT[:12]}) and, per line, `{OPCODE_PY}`,",
        f"`{OPCODE_H}` (to 3.12), `{METADATA_PY}` and",
        f"`{METADATA_H}` (3.13+).",
        "",
        "OPCODES[version][name] = (number, argument kinds, inline cache entries); kinds: c const,",
        "n name, j relative jump, a absolute jump, l local, f free / cell, x has an argument",
        "(3.13+ only; before, an argument is `number >= HAVE_ARGUMENT`).",
        'SPECIALIZED[version][name] = (number, base name): 3.11+ adaptive instructions."""',
        "",
        "from __future__ import annotations",
        "",
        "SOURCE_TAGS: dict[tuple[int, int], str] = {",
    ]
    lines += [f'    {v!r}: "{t}",' for v, t in sorted(TAGS.items())]
    lines += ["}", "", "MAGIC_VERSIONS: dict[int, tuple[int, int]] = {"]
    lines += [f"    {m}: {v!r}," for m, v in magics.items()]
    lines += ["}", "", "HAVE_ARGUMENT: dict[tuple[int, int], int] = {"]
    lines += [f"    {v!r}: {t.have_argument}," for v, t in tables.items()]
    lines += ["}", "", "EXTENDED_ARG: dict[tuple[int, int], int] = {"]
    lines += [f"    {v!r}: {t.extended_arg}," for v, t in tables.items()]
    lines += ["}", "", "OPCODES: dict[tuple[int, int], dict[str, tuple[int, str, int]]] = {"]
    for v, t in tables.items():
        lines.append(f"    {v!r}: {{")
        lines += [f'        "{n}": {o!r},' for n, o in t.opcodes().items()]
        lines.append("    },")
    lines += ["}", "", "SPECIALIZED: dict[tuple[int, int], dict[str, tuple[int, str]]] = {"]
    for v, t in tables.items():
        if not t.specialized:
            continue
        lines.append(f"    {v!r}: {{")
        lines += [
            f'        "{n}": ({num}, "{b}"),'
            for n, (num, b) in sorted(t.specialized.items(), key=lambda kv: kv[1][0])
        ]
        lines.append("    },")
    lines += [
        "}",
        "",
        "COMMON_CONSTANTS: dict[tuple[int, int], tuple[tuple[str, object], ...]] = {",
    ]
    for v, t in tables.items():
        if t.common:
            lines.append(f"    {v!r}: ({', '.join(repr(c) for c in t.common)},),")
    lines += ["}", ""]
    return "\n".join(lines)


def ruff_format(source: str) -> str:
    """Format with `ruff format`, so `--check` and the repo's formatter agree."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, our own interpreter
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
            input=source.encode("utf-8"),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return source
    return done.stdout.decode("utf-8").replace("\r\n", "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--source", type=Path, default=None)
    parser.add_argument("--fetch", type=Path, metavar="DIR")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if args.fetch is not None:
        fetch(args.fetch)
        return 0
    source: Path = args.source or default_source()
    if not source.is_dir():
        print(f"no CPython sources at {source}; run with --fetch DIR first", file=sys.stderr)
        return 2
    body = ruff_format(render(source))
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != body:
            print(f"{OUTPUT} is stale; run scripts/generate_python_tables.py", file=sys.stderr)
            return 1
        print(f"{OUTPUT.name} is current")
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(body.encode("utf-8"))
    print(f"wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
