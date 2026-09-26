"""Cross-source agreement between `crypto_registry.py`'s hand-authored
`algorithm_family` values and the vendored CycloneDX registry.

Phase E of `docs/plans/x1-knowledge-base-expansion.md`. The plan's goal for
the CBOM normalization keys was to *generate* them from the vendored
identity layer. Measured first, as the plan's own source policy requires:
of the 43 entries carrying a family, CycloneDX's published variant patterns
resolve 26 and say nothing about the other 17 — which are aliases the
registry carries on purpose (`KYBER` and `CRYSTALSKYBER` for ML-KEM,
`DESEDE` and `HMACSHA256` from JCA's vocabulary) and which CycloneDX, who
publishes canonical names only, has no reason to know.

So this table **cannot** be generated: doing so would delete exactly the
alias coverage that makes it useful on real recovered names. What it can be
is *checked*, which is what happens here — and the check earns its place,
because it found two real defects on first run:

- `RSAOAEP` and `RSAPSS` both claimed family `"RSA"`, where CycloneDX has
  dedicated `RSAES-OAEP` and `RSASSA-PSS` values. Less precise than the
  standard allows.
- `"RSA"` is **not a member of the families enum at all** — CycloneDX splits
  RSA by scheme and has no bare entry. `cyclonedx_17.py` emits
  `algorithmFamily` only for a valid member, so all three RSA entries set a
  field that was then silently dropped on the way out. It looked correct in
  the registry and reached no CBOM.
"""

from __future__ import annotations

import re

import pytest

from cbom_binary_scanner._internal.cbom.crypto_registry import _REGISTRY
from cbom_binary_scanner._internal.cbom.cyclonedx_registry_data import ALGORITHM_FAMILIES
from cbom_binary_scanner._internal.x1.identity_generated import ALGORITHM_FAMILY_DEFS


def _pattern_to_regex(pattern: str) -> str:
    """CycloneDX variant patterns into a regex.

    The grammar is small and published: `[x]` optional, `(a|b)` alternation,
    `{name}` a numeric parameter (key length, tag length, salt length).
    Separators are made optional so a normalised `AES256GCM` matches the
    canonical `AES-256-GCM` — the registry's own keys are normalised that
    way, and comparing canonical against canonical would test nothing.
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
    """Guards the check itself: if the pattern grammar changed upstream and
    nothing compiled, every agreement test below would pass vacuously."""
    assert len(_RESOLVERS) > 100


@pytest.mark.parametrize("key", _FAMILIED)
def test_every_declared_family_is_a_real_cyclonedx_enum_member(key: str) -> None:
    """The defect that shipped. `cyclonedx_17.py` writes `algorithmFamily`
    only when the value is a member, so a non-member is not a validation
    error anywhere — it is a field that quietly never appears in the
    output."""
    family = _REGISTRY[key].algorithm_family
    assert family in ALGORITHM_FAMILIES, (
        f"{key} declares family {family!r}, which is not a CycloneDX "
        f"algorithmFamiliesEnum member and would be dropped from the CBOM"
    )


@pytest.mark.parametrize("key", _FAMILIED)
def test_a_family_the_patterns_can_resolve_is_the_family_we_declare(key: str) -> None:
    """Where CycloneDX's own patterns have an opinion, ours must match it.

    An entry the patterns cannot resolve is skipped rather than failed: the
    registry deliberately carries alias vocabularies (round-3 PQC candidate
    names, JCA spellings) that a canonical-names-only source does not
    publish, and requiring coverage there would be requiring CycloneDX to
    know things it does not claim to.
    """
    resolved = {family for family, regex in _RESOLVERS if regex.fullmatch(key)}
    if not resolved:
        pytest.skip(f"{key} is an alias CycloneDX publishes no pattern for")
    assert _REGISTRY[key].algorithm_family in resolved, (
        f"{key} declares {_REGISTRY[key].algorithm_family!r} but CycloneDX's "
        f"variant patterns resolve it to {sorted(resolved)}"
    )


def test_rsa_schemes_are_distinguished_rather_than_flattened() -> None:
    """Pins the fix. CycloneDX splits RSA by scheme — RSAES-OAEP,
    RSAES-PKCS1, RSASSA-PKCS1, RSASSA-PSS — and has no bare `RSA`. A padding
    scheme is exactly the thing a CBOM reader needs, so collapsing all three
    entries onto one unusable value lost the distinction twice over."""
    assert _REGISTRY["RSAOAEP"].algorithm_family == "RSAES-OAEP"
    assert _REGISTRY["RSAPSS"].algorithm_family == "RSASSA-PSS"
    # A bare "RSA" recovered from a binary names neither direction nor
    # padding, so it identifies none of the four schemes. `None` is the
    # honest answer, the same rule this registry already applies to a bare
    # "AES" key size.
    assert _REGISTRY["RSA"].algorithm_family is None
    assert "RSA" not in ALGORITHM_FAMILIES
