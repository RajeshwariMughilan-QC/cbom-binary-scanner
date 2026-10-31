"""Find DER-encoded OIDs and report those the knowledge base can attribute (N2-adjacent).

An OID in a binary (certificate, key blob, OpenSSL object table) means the
binary handles that algorithm. DER encoding is exact, so precision is high.

Scanning is structural: one pass finds each `0x06 <len>` candidate and looks
its content up in a dict. Cost is linear in the data, not the catalog
(per-pattern `bytes.find` would cost ~1.4 s per file for 1,348 OIDs).

- The match is zero-width (lookahead), so overlapping candidates are found.
- Only short-form lengths, as in `x1/oid.py`; no crypto OID needs 128+ bytes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from cbom_binary_scanner._internal.x1.compiled import OID_SCAN_INDEX
from cbom_binary_scanner._internal.x1.oid import oid_to_der
from cbom_binary_scanner._internal.x1.schema import DetectionProfile, OidAttribution

_DER_OID_TAG = 0x06

# Lookahead, so overlapping candidates are all found; the length class is
# bounded below by the index's own minimum content length (see
# `scripts/compile_x1.py` — 3 octets, because the tag and length octet are
# part of the match, making the shortest admissible pattern 5 bytes) and
# above by the short-form limit.
_MIN_CONTENT_BYTES = 3
_OID_CANDIDATE = re.compile(
    rb"(?=\x06([" + bytes([_MIN_CONTENT_BYTES]) + rb"-\x7f]))",
    re.DOTALL,
)


@dataclass(frozen=True)
class OidHit:
    registry_ref: str
    oid: str
    offset: int


def scan_oids(data: bytes, index: dict[bytes, OidAttribution] | None = None) -> tuple[OidHit, ...]:
    """Every attributable OID in `data`, in buffer order. `offset` is the tag byte's offset."""
    table = OID_SCAN_INDEX if index is None else index
    hits: list[OidHit] = []
    for match in _OID_CANDIDATE.finditer(data):
        start = match.start()
        length = data[start + 1]
        content = data[start + 2 : start + 2 + length]
        if len(content) != length:
            continue  # truncated at the end of the buffer
        attribution = table.get(content)
        if attribution is not None:
            hits.append(OidHit(attribution.registry_ref, attribution.oid, start))
    return tuple(hits)


def index_for_profiles(profiles: tuple[DetectionProfile, ...]) -> dict[bytes, OidAttribution]:
    """OID index over just these profiles (mainly for tests that want a fixed catalog)."""
    index: dict[bytes, OidAttribution] = {}
    for profile in profiles:
        for oid in profile.oids:
            index[oid_to_der(oid)[2:]] = OidAttribution(
                oid=oid, registry_ref=profile.registry_ref, source="profile"
            )
    return index
