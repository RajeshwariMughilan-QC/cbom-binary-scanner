"""BOM-level fields whose shape is identical in CycloneDX 1.6 and 1.7 —
`metadata.tools`/`.component`/`.properties` and `compositions` (both schemas
in `tests/fixtures/cyclonedx/`). Component-level fields stay in each version's
own adapter, where they differ.

This is where a CBOM says *how complete it is*. Without it an empty
`components` array cannot be told apart: "scanned, no cryptography" and
"could not read the file at all" produced the same document.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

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
    return result


def compositions(doc: CbomDocument) -> list[dict[str, object]]:
    composition: dict[str, object] = {"aggregate": doc.aggregate}
    if doc.subject_name:
        composition["assemblies"] = [_SUBJECT_REF]
    return [composition]
