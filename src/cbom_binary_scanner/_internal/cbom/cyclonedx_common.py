"""BOM-level fields shared by CycloneDX 1.6 and 1.7.

`metadata.tools`, `metadata.component`, `metadata.properties` and `compositions`.
`compositions` states how complete the CBOM is, so an empty `components` list
can be told apart: "no cryptography found" vs. "could not read the file".
"""

from __future__ import annotations

import json
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import quote

from cbom_binary_scanner._internal.cbom.ir import CbomDocument

_TOOL_NAME = "cbom-binary-scanner"
_SUBJECT_REF = "scanned-artifact"


def _tool_version() -> str:
    try:
        return version(_TOOL_NAME)
    except PackageNotFoundError:  # running from a source tree that was never installed
        return "unknown"


def metadata(doc: CbomDocument, timestamp: str) -> dict[str, object]:
    result: dict[str, object] = {
        "timestamp": timestamp,
        "tools": {
            "components": [{"type": "application", "name": _TOOL_NAME, "version": _tool_version()}]
        },
    }
    if doc.subject_name:
        result["component"] = {"type": "file", "name": doc.subject_name, "bom-ref": _SUBJECT_REF}
    if doc.coverage:
        # One property per fact. A gap and an informational flag get different
        # names so a consumer can filter on the name alone.
        result["properties"] = [
            {
                "name": "cbom:coverage_gap" if c.gap else "cbom:coverage",
                "value": f"{c.flag}: {c.detail}" if c.detail else c.flag,
            }
            for c in doc.coverage
        ]
    # The optional Ghidra pass: how each run went, the parameters no component matches, and
    # the crypto calls no rule interprets. One property per item, JSON.
    extras = [
        *(("cbom:parameter_run", run) for run in doc.parameter_runs),
        *(("cbom:unmatched_call_site", p) for p in doc.unmatched_call_sites),
        *(("cbom:unclassified_crypto_call", c) for c in doc.unclassified_crypto_calls),
    ]
    if extras:
        properties = result.setdefault("properties", [])
        assert isinstance(properties, list)
        properties.extend({"name": n, "value": json.dumps(v, sort_keys=True)} for n, v in extras)
    return result


def _purl(ecosystem: str, name: str, version: object) -> str:
    """Package URL (purl spec): maven `group:artifact`, golang module path, generic otherwise."""
    at = f"@{quote(str(version), safe='')}" if version else ""
    if ecosystem == "maven" and ":" in name:
        group, artifact = name.split(":", 1)
        return f"pkg:maven/{quote(group, safe='.')}/{quote(artifact, safe='.')}{at}"
    if ecosystem == "go":
        return f"pkg:golang/{quote(name, safe='/.')}{at}"
    if ecosystem in ("pypi", "npm", "nuget", "cargo", "gem"):
        return f"pkg:{ecosystem}/{quote(name, safe='.')}{at}"
    return f"pkg:generic/{quote(name, safe='.')}{at}"


def library_components(doc: CbomDocument) -> list[dict[str, object]]:
    """The libraries the artifact contains or links, as CycloneDX `library` components."""
    out: list[dict[str, object]] = []
    for index, lib in enumerate(doc.libraries, start=1):
        name, ecosystem, ver = str(lib["name"]), str(lib["ecosystem"]), lib.get("version")
        component: dict[str, object] = {
            "type": "library",
            "bom-ref": f"library-{index}",
            "name": name.split(":", 1)[1] if ecosystem == "maven" and ":" in name else name,
        }
        if ecosystem == "maven" and ":" in name:
            component["group"] = name.split(":", 1)[0]
        if ver:
            component["version"] = str(ver)
        component["purl"] = _purl(ecosystem, name, ver)
        component["properties"] = [
            {"name": "cbom:library_source", "value": str(lib["source"])},
            {"name": "cbom:confidence", "value": str(lib["confidence"])},
        ]
        out.append(component)
    return out


def compositions(doc: CbomDocument) -> list[dict[str, object]]:
    composition: dict[str, object] = {"aggregate": doc.aggregate}
    if doc.subject_name:
        composition["assemblies"] = [_SUBJECT_REF]
    return [composition]
