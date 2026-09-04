"""Shared helper for validating emitted CBOM output against the real,
vendored CycloneDX JSON schemas (`tests/fixtures/cyclonedx/`) — the same
"validate against real ground truth" discipline used elsewhere in this
project (`javap`, `System.Reflection.Metadata`), applied here to the output
boundary instead of an input parser. Not itself a test module (leading
underscore keeps pytest from collecting it)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

import jsonschema
from referencing import Registry, Resource

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "cyclonedx"
_SUPPORTING_FILES = ("cryptography-defs.schema.json", "jsf-0.82.schema.json", "spdx.schema.json")


@lru_cache(maxsize=2)
def _validator(spec_version: Literal["1.6", "1.7"]) -> jsonschema.Draft7Validator:
    schema_name = f"bom-{spec_version}.schema.json"
    resources = []
    for name in (schema_name, *_SUPPORTING_FILES):
        data = json.loads((_FIXTURES / name).read_text(encoding="utf-8"))
        resources.append((data["$id"], Resource.from_contents(data)))
    registry = Registry().with_resources(resources)
    schema = json.loads((_FIXTURES / schema_name).read_text(encoding="utf-8"))
    return jsonschema.Draft7Validator(schema, registry=registry)


def assert_valid_cyclonedx(
    document: dict[str, object], spec_version: Literal["1.6", "1.7"]
) -> None:
    """Raises `jsonschema.exceptions.ValidationError` (via `.validate()`,
    not the swallow-everything `.is_valid()`) so a real schema violation
    fails the test with the actual mismatch, not just `assert False`."""
    _validator(spec_version).validate(document)
