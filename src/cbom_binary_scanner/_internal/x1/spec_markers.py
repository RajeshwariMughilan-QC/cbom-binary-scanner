"""Scanner markers built from the specification tables (docs/research/0007).

`spec_tables_generated.SPEC_MARKERS` lists, per registry ref, every
implementation-shaped form of a standard's constants that a real build was
observed to contain. This module only groups them into the `FixedByteMarker`
tuples the detection profiles carry, so the profiles stay the single source of
truth for what N3 scans (`native/constants.py` generates its YARA rules from
them).
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.schema import FixedByteMarker
from cbom_binary_scanner._internal.x1.spec_tables_generated import SPEC_MARKERS


def markers_for(registry_ref: str) -> tuple[FixedByteMarker, ...]:
    """The specification-derived markers of one registry ref, in a stable order."""
    return tuple(
        FixedByteMarker(f"spec_{name}", data)
        for ref, name, data in SPEC_MARKERS
        if ref == registry_ref
    )


def spec_registry_refs() -> tuple[str, ...]:
    """Every registry ref that has at least one specification-derived marker."""
    return tuple(sorted({ref for ref, _name, _data in SPEC_MARKERS}))
