"""Merge shared building blocks into the algorithms that contain them.

Some constants belong to several algorithms: SHA-256's round constants
(also SHA-224, FIPS 180-4), Keccak-f[1600] (all SHA-3/SHAKE, FIPS 202),
`expand 32-byte k` (Salsa20, ChaCha). Profiles declare this in
`DetectionProfile.component_of`.

- Alone: the component asset stays (e.g. "SHA-256 compression function").
- Next to a member algorithm: merged into each member present, as extra
  evidence, via `collapse.merge_assets`.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.cbom.crypto_registry import name_key
from cbom_binary_scanner._internal.correlator.collapse import merge_assets
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import SpecificAlgorithm
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

# component registry ref -> the algorithms it is part of, both as name keys.
_MEMBERS: dict[str, frozenset[str]] = {
    name_key(profile.registry_ref): frozenset(map(name_key, profile.component_of))
    for profile in ALL_PROFILES
    if profile.component_of
}


def fold_components(assets: tuple[CryptographicAsset, ...]) -> tuple[CryptographicAsset, ...]:
    """`assets` with component assets merged into members found beside them.

    Components with no member present are kept. Order is preserved."""
    folded = list(assets)
    absorbed: set[int] = set()
    for index, component in enumerate(assets):
        members = _MEMBERS.get(_algorithm_key(component) or "")
        if not members:
            continue
        hosts = [i for i, asset in enumerate(assets) if _algorithm_key(asset) in members]
        for host in hosts:
            folded[host] = merge_assets(folded[host], component)
        if hosts:
            absorbed.add(index)
    return tuple(asset for i, asset in enumerate(folded) if i not in absorbed)


def _algorithm_key(asset: CryptographicAsset) -> str | None:
    if isinstance(asset.hypothesis, SpecificAlgorithm):
        return name_key(asset.hypothesis.name)
    return None
