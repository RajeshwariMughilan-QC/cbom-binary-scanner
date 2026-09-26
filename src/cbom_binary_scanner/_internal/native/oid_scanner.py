"""OID scanning (N2-adjacent — architecture doc §7.4's "strong and cheap"
DER-encoded OID markers): find every DER-encoded object identifier in a
buffer and report the ones the knowledge base can attribute.

An OID present in a binary (typically inside an embedded X.509 certificate,
a DER-encoded public key blob, or an OpenSSL object table) proves the
binary parses or emits that specific algorithm identity — one of the
highest-precision, lowest-cost signals available, since an OID's DER
encoding is exact and unambiguous (no storage-representation variance the
way a big integer has).

**Why this scans structurally rather than pattern-by-pattern.** The first
implementation did what `bignum_scanner.py` does: for each catalog entry,
`bytes.find` its encoding. That is linear in *catalog size*, and it is the
reason the knowledge base's 1,348 vendored OIDs were never wired in —
`docs/plans/x1-knowledge-base-expansion.md` measured `bytes.find` at
~1.06 ms per pattern per 10 MiB, which would have made a full catalog cost
~1.4 s per file. Tiering the catalog was the planned mitigation.

It turns out tiering is not needed, because a DER OID is self-describing.
Tag `0x06` is followed by a length octet and exactly that many content
octets, so the buffer can be scanned *once* for the tag/length pair and each
candidate's content looked up in a dictionary. Cost is then linear in the
*data*, and adding an OID to the catalog costs a dictionary entry and no
scan time at all — 334 attributable OIDs for less than what 35 cost before.

Two details that matter for correctness rather than speed:

- The match is zero-width (a lookahead), so an OID beginning at the second
  byte of a `\\x06\\x06` sequence is still found. A consuming pattern would
  skip it.
- Only short-form lengths are recognised, matching `x1/oid.py`'s encoder:
  no registered crypto OID comes near 128 content octets, and accepting
  long-form here would mean accepting a two-byte length that is far more
  often ordinary data than a genuine identifier.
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
    """Every attributable DER-encoded OID in `data`, in buffer order.

    `offset` is the offset of the TLV's tag byte, not of its content — the
    same convention the previous pattern-matching implementation used, so
    evidence locations stay comparable across the change.
    """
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
    """An ad-hoc index over just these profiles' OIDs.

    Exists for callers that need to scan for a restricted set rather than
    the compiled catalog — chiefly tests, which should be able to state the
    catalog they are asserting against instead of depending on the compiled
    one staying the size it is today.
    """
    index: dict[bytes, OidAttribution] = {}
    for profile in profiles:
        for oid in profile.oids:
            index[oid_to_der(oid)[2:]] = OidAttribution(
                oid=oid, registry_ref=profile.registry_ref, source="profile"
            )
    return index
