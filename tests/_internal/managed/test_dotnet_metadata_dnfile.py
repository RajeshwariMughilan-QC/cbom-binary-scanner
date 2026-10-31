""".NET metadata reader vs. dnfile, an independent parser (dossier 0017).

dnfile (MIT) is a test-only dependency. Over 402 assemblies (.NET 8.0.8 and
.NET Framework 4 on Windows 11), all 815,971 TypeRef/TypeDef/MethodDef/MemberRef
rows matched. These tests keep that true for the tracked assemblies,
including one inside a single-file bundle.
"""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.ingest.dotnet_bundle import entry_bytes, read_bundle
from cbom_binary_scanner._internal.managed.dotnet_metadata import parse_dotnet_metadata

dnfile = pytest.importorskip("dnfile")

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed"


def _text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(getattr(value, "value", value))


def _rows(table: object) -> list[Any]:
    return list(getattr(table, "rows", None) or []) if table is not None else []


def _dnfile_facts(data: bytes) -> dict[str, list[tuple[str, ...]]]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        md = dnfile.dnPE(data=data).net.mdtables
    owner_of = {}
    for t in _rows(md.TypeDef):
        for m in t.MethodList or []:
            owner_of[m.row_index] = (_text(t.TypeNamespace), _text(t.TypeName))
    return {
        "typeref": [(_text(r.TypeNamespace), _text(r.TypeName)) for r in _rows(md.TypeRef)],
        "typedef": [(_text(r.TypeNamespace), _text(r.TypeName)) for r in _rows(md.TypeDef)],
        "method": [
            (*owner_of.get(i, ("", "")), _text(r.Name))
            for i, r in enumerate(_rows(md.MethodDef), start=1)
        ],
        "memberref": [
            (_text(getattr(r.Class.row, "TypeName", None)) if r.Class else "", _text(r.Name))
            for r in _rows(md.MemberRef)
        ],
    }


def _our_facts(data: bytes) -> dict[str, list[tuple[str, ...]]]:
    md = parse_dotnet_metadata(data)
    assert md is not None
    return {
        "typeref": [(t.namespace, t.name) for t in md.type_references],
        "typedef": [(t.namespace, t.name) for t in md.type_definitions],
        "method": [
            (m.owner_namespace, m.owner_name, m.name) for _, m in sorted(md.methods_by_rid.items())
        ],
        "memberref": [(r.owner_name, r.name) for _, r in sorted(md.member_refs_by_rid.items())],
    }


def _bundled_assembly() -> bytes:
    data = (FIXTURES / "dotnet_bundle" / "net8_win_x64.exe").read_bytes()
    manifest = read_bundle(data)
    assert manifest is not None
    entry = next(e for e in manifest.entries if e.path == "CryptoBundle.dll")
    assembly = entry_bytes(data, entry)
    assert assembly is not None
    return assembly


@pytest.mark.parametrize(
    "load",
    [
        *(
            pytest.param(lambda p=p: p.read_bytes(), id=p.name)
            for p in sorted((FIXTURES / "dotnet_dll").glob("*.dll"))
        ),
        pytest.param(_bundled_assembly, id="bundled-CryptoBundle.dll"),
    ],
)
def test_the_metadata_tables_match_dnfile(load: object) -> None:
    data = load()  # type: ignore[operator]
    theirs, ours = _dnfile_facts(data), _our_facts(data)

    for table in theirs:
        assert ours[table] == theirs[table], table
    assert theirs["memberref"], "a crypto fixture references the framework"
