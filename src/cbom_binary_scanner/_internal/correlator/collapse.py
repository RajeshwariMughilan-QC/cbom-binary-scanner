"""Rules 5 ("collapse occurrences") and 2 ("escalate on corroboration") —
the same grouping operation at one granularity, so they're implemented
together rather than as two passes over the evidence list.

Grouping key is `(hypothesis type, hypothesis name, key size, curve)` **within one
`ScanResult`** — the last two are `None` for evidence that states no parameter set, so
every pre-existing grouping is unchanged, and an `RSA` finding with `key_size=1024`
never collapses into an `RSA` finding with `key_size=4096` (the key size is the
security level; collapsing them reports the weaker as the stronger or the reverse).
The architecture doc's own worked example ("A naive tool would emit six findings
[about one artifact]... the correct answer is a small number of cryptographic
assets") is scoped to a single artifact, and a
`ScanResult` already covers exactly one top-level `scan()` call, so no
further scoping key is needed. Keying on the hypothesis *type*, not just its
name, is what keeps rule 7 (refuse to over-specify) intact: a
`FamilyOnlyTier` finding named e.g. "SPN-like block cipher" and a
`SpecificAlgorithmTier` finding that happens to produce the same string
never collapse into one asset — `AlgorithmFamily` and `SpecificAlgorithm`
are distinct dataclass types, so `type(hypothesis)` alone separates them
even under an (unlikely, but not impossible) name collision.

Confidence for a collapsed asset is **not** new math — it reuses
`confidence.py`'s existing, exhaustively-tested `score`/`escalate`
functions exactly as every producer module already does, just with the
`corroboration_count` a single producer can never know (how many *other*,
independent producer tiers agree). This is why `LIBRARY_DECLARED` still
never escalates and `RUNTIME_OBSERVED` still always tops out here: those
invariants live in `confidence.py`'s table, not duplicated in this module.
"""

from __future__ import annotations

from collections.abc import Iterable

from cbom_binary_scanner._internal.confidence import escalate, score
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    COMPILED_IN_TABLE,
    Confidence,
    EvidenceRecord,
    ProducerTier,
    hypothesis_name,
)


def confidence_from_tiers(tiers: Iterable[ProducerTier]) -> Confidence:
    """The one place `corroboration_count` gets turned into a `Confidence` —
    shared by `collapse_occurrences` (deriving tiers from a freshly-grouped
    record list) and `decompose.py` (deriving tiers from two
    already-collapsed assets being merged), so both stay consistent with
    exactly one corroboration rule rather than two similar-but-drifting
    ones."""
    distinct_tiers = set(tiers)
    corroboration_count = len(distinct_tiers) - 1  # 0 if every source shares one tier
    best = Confidence.NONE
    for tier in distinct_tiers:
        best = escalate(best, score(tier, corroboration_count))
    return best


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"asset-{counter[0]}"


def collapse_occurrences(evidence: tuple[EvidenceRecord, ...]) -> tuple[CryptographicAsset, ...]:
    """Group every `EvidenceRecord` in `evidence` into one `CryptographicAsset`
    per distinct (hypothesis type, hypothesis name) pair, in first-seen
    order — "one algorithm used in fifty places is one asset with fifty
    occurrences, not fifty assets" (architecture doc §11, rule 5)."""
    groups: dict[tuple[type, str, int | None, str | None], list[EvidenceRecord]] = {}
    order: list[tuple[type, str, int | None, str | None]] = []
    for record in evidence:
        if record.finding_type == COMPILED_IN_TABLE:
            continue  # kept in `evidence` for audit; a table entry is not a finding
        key = (
            type(record.hypothesis),
            hypothesis_name(record.hypothesis),
            record.parameters.key_size,
            record.parameters.curve,
        )
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(record)

    id_counter = [0]
    assets: list[CryptographicAsset] = []
    for key in order:
        records = groups[key]
        distinct_tiers: tuple[ProducerTier, ...] = tuple(
            sorted({r.producer_tier for r in records}, key=lambda t: t.value)
        )
        assets.append(
            CryptographicAsset(
                asset_id=_next_id(id_counter),
                hypothesis=records[0].hypothesis,
                confidence=confidence_from_tiers(r.producer_tier for r in records),
                producer_tiers=distinct_tiers,
                occurrences=tuple(r.evidence_id for r in records),
                key_size=key[2],
                curve=key[3],
            )
        )
    return tuple(assets)
