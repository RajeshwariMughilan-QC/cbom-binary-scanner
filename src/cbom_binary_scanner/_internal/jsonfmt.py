"""JSON written for people as well as programs: one blank line between the items of a list.

    dumps_spaced(document, "components")

is `json.dumps(document, indent=2, sort_keys=True)` with a blank line between consecutive
components, so each finding reads as its own block. Blank lines are whitespace between JSON
tokens: the text still parses to the same document.
"""

from __future__ import annotations

import json
import textwrap

_PLACEHOLDER = "__spaced_list__"


def dumps_spaced(document: object, key: str, *, indent: int = 2, sort_keys: bool = True) -> str:
    items = document.get(key) if isinstance(document, dict) else None
    if not isinstance(items, list) or len(items) < 2:
        return json.dumps(document, indent=indent, sort_keys=sort_keys)
    assert isinstance(document, dict)
    head = json.dumps({**document, key: _PLACEHOLDER}, indent=indent, sort_keys=sort_keys)
    pad = " " * (2 * indent)
    body = ",\n\n".join(
        textwrap.indent(json.dumps(item, indent=indent, sort_keys=sort_keys), pad) for item in items
    )
    return head.replace(f'"{_PLACEHOLDER}"', "[\n" + body + "\n" + " " * indent + "]", 1)
