"""OID scanning (N2-adjacent — architecture doc §7.4's "strong and cheap"
DER-encoded OID markers). Mirrors ``bignum_scanner.py``'s shape: for each
profile, DER-encode each declared OID, search via ``bytes.find``, emit hits
tagged with the owning profile's ``registry_ref``.

An OID present in a binary (typically inside an embedded X.509 certificate,
a DER-encoded public key blob, or an OpenSSL object table) proves the
binary parses or emits that specific algorithm identity — one of the
highest-precision, lowest-cost signals available, since an OID's DER
encoding is exact and unambiguous (no storage-representation variance the
way a big integer has).
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.x1.oid import oid_to_der
from cbom_binary_scanner._internal.x1.schema import DetectionProfile


@dataclass(frozen=True)
class OidHit:
    registry_ref: str
    oid: str
    offset: int


def _find_all(data: bytes, pattern: bytes) -> list[int]:
    offsets: list[int] = []
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx == -1:
            return offsets
        offsets.append(idx)
        start = idx + 1


def scan_oids(data: bytes, profiles: tuple[DetectionProfile, ...]) -> tuple[OidHit, ...]:
    hits: list[OidHit] = []
    for profile in profiles:
        for oid in profile.oids:
            der = oid_to_der(oid)
            for offset in _find_all(data, der):
                hits.append(OidHit(profile.registry_ref, oid, offset))
    return tuple(hits)
