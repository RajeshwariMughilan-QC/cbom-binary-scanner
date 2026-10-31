"""Turn a validated `DynamicEvent` into an `EvidenceRecord` for the correlator.

- Resolved algorithm -> `SpecificAlgorithm` (`build_algorithm_evidence`).
- Only a negotiated TLS version/suite -> `ProtocolConfig`
  (`build_protocol_evidence`), marked `RUNTIME_OBSERVED` to distinguish it
  from M4's configured TLS.
- Neither -> `None`; the caller records a coverage fact.

The correlator needs no special case: `RUNTIME_OBSERVED` always scores
VERY_HIGH and collapse takes the max, and nothing reads `InvokedStatus`, so
an unobserved event never lowers a static finding.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.dynamic.schema import DynamicEvent
from cbom_binary_scanner._internal.evidence import (
    CryptoParameters,
    EvidenceRecord,
    EvidenceType,
    Location,
    ProtocolConfig,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    build_protocol_evidence,
)

_PRODUCER_MODULE = "M6"

# `ProtocolConfig.version` is documented in `evidence.py` as the bare
# version ("1.2", "1.3"), while collectors report whatever their underlying
# tool says (eCapture logs "TLS 1.3"). Strip a leading protocol name when
# present; pass anything unrecognized through untouched rather than
# dropping a value we simply didn't anticipate the shape of.
_TLS_VERSION_PREFIXES = ("TLS ", "TLSv", "TLS", "SSL ", "SSLv", "SSL")


def normalize_tls_version(raw: str) -> str:
    stripped = raw.strip()
    for prefix in _TLS_VERSION_PREFIXES:
        if stripped.startswith(prefix):
            remainder = stripped[len(prefix) :].strip()
            if remainder:
                return remainder
    return stripped


def to_evidence(
    event: DynamicEvent,
    *,
    evidence_id: str,
    artifact_path: str,
    containment_chain: tuple[str, ...] = (),
) -> EvidenceRecord | None:
    """Evidence for `event`, or `None` if it resolved no algorithm or protocol parameter.

    `artifact_path` comes from the caller: events carry the artifact's hash, not its path.
    """
    location = Location(
        file=event.location.module_path,
        function=event.location.function,
    )
    confidence = score(SpecificAlgorithmTier.RUNTIME_OBSERVED, 0)

    if event.algorithm is not None:
        return build_algorithm_evidence(
            evidence_id=evidence_id,
            artifact_path=artifact_path,
            containment_chain=containment_chain,
            location=location,
            algorithm=SpecificAlgorithm(name=event.algorithm),
            evidence_type=EvidenceType.RUNTIME_OBSERVED,
            producer_module=_PRODUCER_MODULE,
            producer_tier=SpecificAlgorithmTier.RUNTIME_OBSERVED,
            confidence=confidence,
            operation=event.operation.value,
            parameters=_crypto_parameters(event),
            invoked=event.observation_status,
            detection_method=f"dynamic:{event.collector.value}",
        )

    parameters = event.parameters
    if parameters.tls_version is not None or parameters.cipher_suite is not None:
        suites = () if parameters.cipher_suite is None else (parameters.cipher_suite,)
        raw_version = parameters.tls_version
        version = None if raw_version is None else normalize_tls_version(raw_version)
        return build_protocol_evidence(
            evidence_id=evidence_id,
            artifact_path=artifact_path,
            containment_chain=containment_chain,
            location=location,
            protocol=ProtocolConfig(protocol_type="tls", version=version, cipher_suites=suites),
            evidence_type=EvidenceType.RUNTIME_OBSERVED,
            producer_module=_PRODUCER_MODULE,
            producer_tier=SpecificAlgorithmTier.RUNTIME_OBSERVED,
            confidence=confidence,
            operation=event.operation.value,
            parameters=_crypto_parameters(event),
            invoked=event.observation_status,
            detection_method=f"dynamic:{event.collector.value}",
        )

    return None


def _crypto_parameters(event: DynamicEvent) -> CryptoParameters:
    """The `DynamicParameters` fields that fit `CryptoParameters`.

    TLS fields travel in the `ProtocolConfig`; `group` and `kdf_name` have no field yet."""
    return CryptoParameters(
        key_size=event.parameters.key_size_bits,
        curve=event.parameters.curve,
        mode=event.parameters.mode,
        padding=event.parameters.padding,
        hash_algorithm=event.parameters.hash_algorithm,
    )
