"""Rule 6: split composites like `SHA256withRSA` into hash and signature assets.

The two halves carry different risks. The table follows JCA `<hash>with<sig>`
naming (not exhaustive: no PSS/MGF1 or SHA-3 forms yet).

- Hash names are hyphenated (`SHA256` -> `SHA-256`) to match other producers.
- A half merges into an existing asset for the same algorithm, which keeps
  its `asset_id`. `composite_with` links are set afterwards (`_link`), so
  they point at surviving ids.
- Merge confidence uses `collapse.confidence_from_tiers`.
"""

from __future__ import annotations

from dataclasses import replace

from cbom_binary_scanner._internal.correlator.collapse import (
    AssetKey,
    asset_key,
    merge_assets,
)
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import SpecificAlgorithm

_COMPOSITE_SIGNATURE_ALGORITHMS: dict[str, tuple[str, str]] = {
    "MD5withRSA": ("MD5", "RSA"),
    "SHA1withRSA": ("SHA-1", "RSA"),
    "SHA224withRSA": ("SHA-224", "RSA"),
    "SHA256withRSA": ("SHA-256", "RSA"),
    "SHA384withRSA": ("SHA-384", "RSA"),
    "SHA512withRSA": ("SHA-512", "RSA"),
    "SHA1withDSA": ("SHA-1", "DSA"),
    "SHA224withDSA": ("SHA-224", "DSA"),
    "SHA256withDSA": ("SHA-256", "DSA"),
    "SHA1withECDSA": ("SHA-1", "ECDSA"),
    "SHA224withECDSA": ("SHA-224", "ECDSA"),
    "SHA256withECDSA": ("SHA-256", "ECDSA"),
    "SHA384withECDSA": ("SHA-384", "ECDSA"),
    "SHA512withECDSA": ("SHA-512", "ECDSA"),
}


def _identity(asset: CryptographicAsset) -> AssetKey:
    return asset_key(asset.hypothesis, asset.key_size, asset.curve, asset.mode)


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"asset-decomposed-{counter[0]}"


def decompose_composites(assets: tuple[CryptographicAsset, ...]) -> tuple[CryptographicAsset, ...]:
    result: dict[AssetKey, CryptographicAsset] = {}
    order: list[AssetKey] = []
    id_counter = [0]

    def _insert(asset: CryptographicAsset, *, mint_new_id: bool) -> None:
        key = _identity(asset)
        if key in result:
            result[key] = merge_assets(result[key], asset)
            return
        result[key] = replace(asset, asset_id=_next_id(id_counter)) if mint_new_id else asset
        order.append(key)

    def _link(key_a: AssetKey, key_b: AssetKey) -> None:
        asset_a, asset_b = result[key_a], result[key_b]
        if asset_b.asset_id not in asset_a.composite_with:
            result[key_a] = replace(
                asset_a, composite_with=(*asset_a.composite_with, asset_b.asset_id)
            )

    for asset in assets:
        composite = (
            _COMPOSITE_SIGNATURE_ALGORITHMS.get(asset.hypothesis.name)
            if isinstance(asset.hypothesis, SpecificAlgorithm)
            else None
        )
        if composite is None:
            _insert(asset, mint_new_id=False)
            continue

        hash_name, signature_name = composite
        # The key size and curve belong to the signature half: SHA256withRSA over a
        # 2048-bit key is a 2048-bit RSA and a SHA-256 with no key at all.
        hash_half = replace(
            asset,
            hypothesis=SpecificAlgorithm(name=hash_name),
            composite_with=(),
            key_size=None,
            curve=None,
            mode=None,
        )
        signature_half = replace(
            asset, hypothesis=SpecificAlgorithm(name=signature_name), composite_with=()
        )
        _insert(hash_half, mint_new_id=True)
        _insert(signature_half, mint_new_id=True)
        _link(_identity(hash_half), _identity(signature_half))
        _link(_identity(signature_half), _identity(hash_half))

    return tuple(result[key] for key in order)
