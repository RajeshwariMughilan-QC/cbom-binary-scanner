"""Rule 3: downgrade on contradiction, narrow form (ADR 0008).

`java.security`'s `jdk.tls.disabledAlgorithms` / `jdk.certpath.disabledAlgorithms`
says an algorithm is disabled. If M2/M3 independently find that algorithm
in use, that is a contradiction. The broader rule 3 needs N5 (not built).
"""

from __future__ import annotations

from dataclasses import replace

from cbom_binary_scanner._internal.confidence import downgrade
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import AlgorithmFamily, SpecificAlgorithm


def _asset_algorithm_name(asset: CryptographicAsset) -> str | None:
    if isinstance(asset.hypothesis, (AlgorithmFamily, SpecificAlgorithm)):
        return asset.hypothesis.name
    return None


def contradict_disabled_algorithms(
    assets: tuple[CryptographicAsset, ...],
    disabled_directives: tuple[str, ...],
) -> tuple[CryptographicAsset, ...]:
    """Downgrade by one step any asset whose name exactly matches a disabled directive.

    `disabled_directives` comes only from `java.security` findings; other
    `ProtocolConfig`s describe selections, not prohibitions.
    Matching is literal: `RSA keySize < 1024` is not evaluated.
    """
    if not disabled_directives:
        return assets

    disabled = set(disabled_directives)
    result: list[CryptographicAsset] = []
    for asset in assets:
        name = _asset_algorithm_name(asset)
        if name is not None and name in disabled:
            result.append(replace(asset, confidence=downgrade(asset.confidence)))
        else:
            result.append(asset)
    return tuple(result)
