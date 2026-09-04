"""Rule 3 (downgrade on contradiction) — a narrower form than ADR 0005's
original (broader) N5-dependent envisioning, buildable now that M4
(`_internal/artifact_config/`) produces a genuinely *conflicting* claim
without needing N5: `java.security`'s `jdk.tls.disabledAlgorithms`/
`jdk.certpath.disabledAlgorithms` directive is a real, explicit "this
algorithm/protocol is disabled" fact — if an M2/M3 producer independently
claims that same disabled algorithm is *used* elsewhere in the same
artifact, that's a genuine contradiction (the claim of use didn't come from
re-parsing the policy file itself, so it isn't circular).

Scoped to exactly the real conflicting-claim shape M4 actually produces, not
guessed ahead of it existing — see `docs/decisions/0008-artifact-config-
scanner-scope.md`. The broader structural-finding-vs-library-evidence form
of rule 3 (ADR 0005's original envisioning) still needs N5, which doesn't
exist yet.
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
    """Downgrades (never removes) an `AlgorithmFamily`/`SpecificAlgorithm`
    asset's confidence by one step (`confidence.py`'s `downgrade`, the same
    one `constrain.py` already uses for rule 1) when its name exactly
    matches a real, explicit disabled-algorithm/protocol directive from
    `java.security` — `disabled_directives` is the flattened `cipher_suites`
    of every `java_security`-sourced M4 `ProtocolConfig` finding in this
    scan (see `pipeline.py`'s `scan_artifact`), never every `ProtocolConfig`
    finding generically (Android netsec/OpenSSL config/Spring Boot
    `ProtocolConfig`s report a *selected* configuration, not a policy
    prohibition — conflating the two would invent contradictions the policy
    file never actually states).

    Matches by exact literal string only — a constraint expression like
    `"RSA keySize < 1024"` is never evaluated, only compared verbatim, so it
    contradicts an asset whose name is that exact literal and nothing else.
    This is a deliberate, honest gap (this project would rather miss a
    constraint-expression contradiction than guess at evaluating one), not
    an oversight.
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
