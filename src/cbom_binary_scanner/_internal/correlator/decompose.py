"""Rule 6 ("decompose composites") — `SHA256withRSA` becomes two linked
components, hash and signature, because the migration implications differ
for each (a hash weakness and a signature-scheme break are different risks
with different remediations).

The table below is the standard, real JCA `Signature` algorithm naming
convention (`<hash>with<sig>`) — every entry is a name real code actually
uses, including `SHA256withRSA`/`SHA256withECDSA`/`SHA512withRSA`/
`SHA512withECDSA`, the exact composite names the real BouncyCastle jar
validation (Phase 5, ADR 0004) found. Not exhaustive of every JCA signature
algorithm (RSASSA-PSS's `SHA256withRSAandMGF1` form and the SHA-3 family
aren't included) — extending it is adding a table row, not a redesign.

Hash halves are normalized to the hyphenated canonical form (`SHA256` ->
`SHA-256`) used elsewhere in this project (`native/constants.py`'s SHA-256
constant scan, `MessageDigest.getInstance("SHA-256")` in JCA itself) — the
JCA `Signature` naming convention omits the hyphen, but a decomposed hash
component must use the same spelling other tiers already use, or it would
never merge with independently-found evidence for the same hash algorithm.

**Merges, not just splits, and the cross-reference survives the merge.** A
composite's hash/signature halves are merged into any already-collapsed
asset for that same algorithm (e.g. a `SHA256withRSA` finding's `RSA` half
merges with an independently-found `KeyPairGenerator.getInstance("RSA")`
asset) rather than sitting alongside it as a duplicate. Critically, when a
half merges into a pre-existing asset, that asset keeps *its own* original
`asset_id` — so the sibling half's `composite_with` reference is filled in
*after* both halves have been inserted (`_link`, below), pointing at
whichever `asset_id` actually survived, never a synthetic id that got
discarded by a merge. Confidence for a merge reuses `collapse.py`'s
`confidence_from_tiers` — the exact same corroboration math a
freshly-collapsed asset uses, not separate, drifting logic.
"""

from __future__ import annotations

from dataclasses import replace

from cbom_binary_scanner._internal.correlator.collapse import confidence_from_tiers
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import SpecificAlgorithm, hypothesis_name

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

_Key = tuple[type, str, int | None, str | None]


def _identity(asset: CryptographicAsset) -> _Key:
    return (
        type(asset.hypothesis),
        hypothesis_name(asset.hypothesis),
        asset.key_size,
        asset.curve,
    )


def _merge(existing: CryptographicAsset, incoming: CryptographicAsset) -> CryptographicAsset:
    merged_tiers = tuple(
        sorted(set(existing.producer_tiers) | set(incoming.producer_tiers), key=lambda t: t.value)
    )
    merged_occurrences = tuple(
        dict.fromkeys((*existing.occurrences, *incoming.occurrences))
    )  # de-duplicate, preserve first-seen order
    merged_composite_with = tuple(
        dict.fromkeys((*existing.composite_with, *incoming.composite_with))
    )
    return replace(
        existing,
        confidence=confidence_from_tiers(merged_tiers),
        producer_tiers=merged_tiers,
        occurrences=merged_occurrences,
        composite_with=merged_composite_with,
    )


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"asset-decomposed-{counter[0]}"


def decompose_composites(assets: tuple[CryptographicAsset, ...]) -> tuple[CryptographicAsset, ...]:
    result: dict[_Key, CryptographicAsset] = {}
    order: list[_Key] = []
    id_counter = [0]

    def _insert(asset: CryptographicAsset, *, mint_new_id: bool) -> None:
        key = _identity(asset)
        if key in result:
            result[key] = _merge(result[key], asset)
            return
        result[key] = replace(asset, asset_id=_next_id(id_counter)) if mint_new_id else asset
        order.append(key)

    def _link(key_a: _Key, key_b: _Key) -> None:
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
        hash_key: _Key = (SpecificAlgorithm, hash_name, None, None)
        signature_key: _Key = (SpecificAlgorithm, signature_name, asset.key_size, asset.curve)
        _insert(
            replace(
                asset,
                hypothesis=SpecificAlgorithm(name=hash_name),
                composite_with=(),
                key_size=None,
                curve=None,
            ),
            mint_new_id=True,
        )
        _insert(
            replace(asset, hypothesis=SpecificAlgorithm(name=signature_name), composite_with=()),
            mint_new_id=True,
        )
        _link(hash_key, signature_key)
        _link(signature_key, hash_key)

    return tuple(result[key] for key in order)
