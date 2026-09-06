"""Turns a validated `DynamicEvent` into an `EvidenceRecord` the existing
correlator (M7) already knows how to consume — the piece that makes M6's
output actually reach the CBOM rather than stopping at the collector.

Two mappings, chosen by what the event actually resolved, never by what
would look most complete:

- An event carrying a resolved **algorithm** name becomes a
  `SpecificAlgorithm` hypothesis via `build_algorithm_evidence`.
- An event carrying only a negotiated **TLS version/suite** becomes a
  `ProtocolConfig` hypothesis via `build_protocol_evidence` — the same
  hypothesis type M4 uses for *configured* TLS, distinguished from it by
  `evidence_type=RUNTIME_OBSERVED` rather than by a parallel type. That
  configured-vs-negotiated distinction is the whole point of the finding
  (architecture doc §10: the negotiated answer does not exist until two
  systems talk), and it stays visible in the output.
- An event with neither returns `None`. An operation with no resolved
  algorithm and no protocol parameters is a real observation, but it is not
  a claim about any *named* cryptographic asset, and there is no honest
  hypothesis type for "something cryptographic happened here" — inventing
  one would be exactly the over-specification `evidence.py`'s type split
  exists to prevent. The caller records a coverage fact instead.

Why `RUNTIME_OBSERVED` needs no special-casing in the correlator: it scores
`VERY_HIGH` unconditionally in `confidence.py`'s table, and the correlator's
collapse step escalates by taking the max — so "runtime-observed outranks
every static evidence type" (architecture doc §10, rule 1) already holds by
construction, without a rule that names it. Rule 2 (`invoked: unobserved`
never downgrades a static finding) holds the same way: nothing in the
correlator reads `InvokedStatus` at all, so an unobserved event cannot
lower anything — it rides along as the annotation it is meant to be.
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
    """`None` when the event resolved neither an algorithm nor any protocol
    parameter — see module docstring.

    `artifact_path` is supplied by the caller rather than taken from the
    event: a `DynamicEvent` carries `artifact_sha256` (identity) but no
    path, because a collector watching a live process knows what it
    observed, not where the scanned artifact sits in a containment chain.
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
    """Maps the subset of `DynamicParameters` that `CryptoParameters` can
    hold. `group`/`kdf_name`/`tls_version`/`cipher_suite`/`provider` have no
    `CryptoParameters` field — the first two are simply not representable
    yet, and the rest are carried by the `ProtocolConfig` hypothesis itself
    for TLS events, so nothing is silently lost that this schema has a place
    for."""
    return CryptoParameters(
        key_size=event.parameters.key_size_bits,
        curve=event.parameters.curve,
        mode=event.parameters.mode,
        padding=event.parameters.padding,
        hash_algorithm=event.parameters.hash_algorithm,
    )
