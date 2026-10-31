"""Check `crypto_registry.py`'s `algorithm_family` values against the vendored CycloneDX registry.

The table cannot be generated: CycloneDX patterns resolve 26 of 43 entries;
the other 17 are deliberate aliases (`KYBER`, `DESEDE`, `HMACSHA256`).
So it is checked instead. The check found two defects:
- `RSAOAEP`/`RSAPSS` used family "RSA" instead of `RSAES-OAEP`/`RSASSA-PSS`.
- "RSA" is not in the families enum, so `algorithmFamily` was silently dropped.
"""

from __future__ import annotations

import re

import pytest

from cbom_binary_scanner._internal.cbom.crypto_registry import _REGISTRY
from cbom_binary_scanner._internal.cbom.cyclonedx_registry_data import ALGORITHM_FAMILIES
from cbom_binary_scanner._internal.x1.identity_generated import ALGORITHM_FAMILY_DEFS


def _pattern_to_regex(pattern: str) -> str:
    """Compile a CycloneDX variant pattern into a regex.

    Grammar: `[x]` optional, `(a|b)` alternation, `{name}` a number. Separators
    are optional so normalised keys like `AES256GCM` match.
    """
    out: list[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "[":
            depth, j = 1, i + 1
            while j < len(pattern) and depth:
                depth += (pattern[j] == "[") - (pattern[j] == "]")
                j += 1
            out.append("(?:" + _pattern_to_regex(pattern[i + 1 : j - 1]) + ")?")
            i = j
        elif char == "(":
            depth, j = 1, i + 1
            while j < len(pattern) and depth:
                depth += (pattern[j] == "(") - (pattern[j] == ")")
                j += 1
            inner = pattern[i + 1 : j - 1]
            out.append("(?:" + "|".join(_pattern_to_regex(a) for a in inner.split("|")) + ")")
            i = j
        elif char == "{":
            out.append("[0-9]+")
            i = pattern.index("}", i) + 1
        elif char == "-":
            out.append("-?")
            i += 1
        else:
            out.append(re.escape(char))
            i += 1
    return "".join(out)


def _resolvers() -> list[tuple[str, re.Pattern[str]]]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for family in ALGORITHM_FAMILY_DEFS:
        for variant in family.variants:
            try:
                compiled.append(
                    (
                        family.family,
                        re.compile("^" + _pattern_to_regex(variant.pattern) + "$", re.I),
                    )
                )
            except re.error:  # pragma: no cover - a pattern we cannot compile is skipped
                continue
    return compiled


_RESOLVERS = _resolvers()

_FAMILIED = sorted(k for k, e in _REGISTRY.items() if e.algorithm_family is not None)


def test_the_vendored_patterns_compile_into_something_usable() -> None:
    """The patterns compile; otherwise the checks below would pass vacuously."""
    assert len(_RESOLVERS) > 100


@pytest.mark.parametrize("key", _FAMILIED)
def test_every_declared_family_is_a_real_cyclonedx_enum_member(key: str) -> None:
    """Every declared family is a CycloneDX enum member (others are silently dropped)."""
    family = _REGISTRY[key].algorithm_family
    assert family in ALGORITHM_FAMILIES, (
        f"{key} declares family {family!r}, which is not a CycloneDX "
        f"algorithmFamiliesEnum member and would be dropped from the CBOM"
    )


@pytest.mark.parametrize("key", _FAMILIED)
def test_a_family_the_patterns_can_resolve_is_the_family_we_declare(key: str) -> None:
    """Where CycloneDX patterns resolve an entry, our family matches (aliases skipped)."""
    resolved = {family for family, regex in _RESOLVERS if regex.fullmatch(key)}
    if not resolved:
        pytest.skip(f"{key} is an alias CycloneDX publishes no pattern for")
    assert _REGISTRY[key].algorithm_family in resolved, (
        f"{key} declares {_REGISTRY[key].algorithm_family!r} but CycloneDX's "
        f"variant patterns resolve it to {sorted(resolved)}"
    )


def test_rsa_schemes_are_distinguished_rather_than_flattened() -> None:
    """RSA entries use the scheme families (RSAES-OAEP, RSAES-PKCS1, RSASSA-PKCS1, RSASSA-PSS)."""
    assert _REGISTRY["RSAOAEP"].algorithm_family == "RSAES-OAEP"
    assert _REGISTRY["RSAPSS"].algorithm_family == "RSASSA-PSS"
    # A bare "RSA" recovered from a binary names neither direction nor
    # padding, so it identifies none of the four schemes. `None` is the
    # honest answer, the same rule this registry already applies to a bare
    # "AES" key size.
    assert _REGISTRY["RSA"].algorithm_family is None
    assert "RSA" not in ALGORITHM_FAMILIES
