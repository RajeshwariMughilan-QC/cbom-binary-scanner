"""s2n-tls security policies for the C parameter rules (dossier 0029).

`s2n_config_set_cipher_preferences(config, "20240501")`: the name stands for a minimum TLS
version, cipher suites, curves and post-quantum groups. `s2n_tables_generated.json` (from
`scripts/generate_c_param_rules_s2n.py`) holds, per name, what every vendored s2n release agrees
on; an alias the releases point at different policies ("default") keeps only its name. A name no
release defines is reported as written (`s2n_policy_name`), with no contents.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from functools import cache
from importlib import resources
from typing import Any

from cbom_binary_scanner._internal.params.rules import RuleSet

# decode.py imports this module: its types are spelled here, not imported (no cycle).
Value = dict[str, object]
Decoded = str | int
Decoder = Callable[[Sequence[Value], RuleSet], list[Decoded]]


def _strs(values: Sequence[Value]) -> list[str]:
    return [v["str"] for v in values if isinstance(v.get("str"), str)]  # type: ignore[misc]


_POLICY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")


@cache
def document() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    text = package.joinpath("s2n_tables_generated.json").read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def _name(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    return [s for s in _strs(values) if _POLICY_NAME.fullmatch(s)]


def _part(field: str) -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        policies: dict[str, dict[str, str]] = document()["policies"]
        return [policies[s][field] for s in _strs(values) if field in policies.get(s, {})]

    return decode


S2N_DECODERS: dict[str, Decoder] = {
    "s2n_policy_name": _name,
    "s2n_policy_versions": _part("tls_versions"),
    "s2n_policy_suites": _part("cipher_suites"),
    "s2n_policy_groups": _part("tls_groups"),
}
