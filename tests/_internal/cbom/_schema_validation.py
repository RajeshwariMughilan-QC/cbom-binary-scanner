"""Helper: validate CBOM output against the vendored CycloneDX schemas.

Schemas live in `tests/fixtures/cyclonedx/`.

Not a test module (leading underscore)."""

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
    """Validate `document`; raises `ValidationError` with the actual mismatch."""
    _validator(spec_version).validate(document)
