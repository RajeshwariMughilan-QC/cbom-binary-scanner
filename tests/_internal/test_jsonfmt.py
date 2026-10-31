"""Blank lines between findings keep the document valid and unchanged."""

from __future__ import annotations

import json

from cbom_binary_scanner._internal.jsonfmt import dumps_spaced


def test_items_are_separated_by_a_blank_line_and_the_json_is_unchanged() -> None:
    document = {"z": 1, "components": [{"name": "rsa", "p": [1, 2]}, {"name": "aes"}], "a": "x"}
    text = dumps_spaced(document, "components")
    assert json.loads(text) == document
    assert '},\n\n    {\n      "name": "aes"' in text
    assert text.count("\n\n") == 1


def test_a_short_or_missing_list_is_plain_json() -> None:
    for document in ({"components": [{"a": 1}]}, {"other": [1, 2]}, [1, 2]):
        assert dumps_spaced(document, "components") == json.dumps(
            document, indent=2, sort_keys=True
        )
