"""DER encoding of dotted-notation OIDs (X.690 §8.19).

The handoff doc calls DER-encoded OIDs "strong and cheap" (§7.4): present in
any binary that parses or emits keys/certs, and — unlike a big-integer
constant — an OID has exactly one DER encoding, so there's no materializer
here, just an encoder. Used by ``native/oid_scanner.py`` to scan for every
profile's ``oids`` field.

First two arcs are combined as ``40*arc1 + arc2`` (X.690 §8.19.4); every
later arc is base-128 encoded with the continuation bit set on every byte
but the last (§8.19.2). All crypto OIDs of interest here are short enough
that the DER length octet is always short-form (a single byte, high bit
clear) — long-form length encoding isn't implemented since nothing in
``x1/profiles.py`` produces an OID anywhere near 128 content bytes.
"""

from __future__ import annotations

_DER_OID_TAG = 0x06


def _encode_base128(value: int) -> bytes:
    if value == 0:
        return bytes([0])
    chunks = []
    remaining = value
    while remaining > 0:
        chunks.append(remaining & 0x7F)
        remaining >>= 7
    chunks.reverse()
    return bytes(chunk | 0x80 if i < len(chunks) - 1 else chunk for i, chunk in enumerate(chunks))


def oid_to_der(dotted: str) -> bytes:
    """Full DER TLV encoding (tag 0x06, length, content) for a dotted-decimal
    OID string, e.g. ``"1.2.840.113549.1.1.1"``."""
    arcs = [int(a) for a in dotted.split(".")]
    if len(arcs) < 2:
        msg = f"OID must have at least two arcs: {dotted!r}"
        raise ValueError(msg)
    content = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        content += _encode_base128(arc)
    if len(content) >= 128:
        msg = f"OID content too long for short-form DER length encoding: {dotted!r}"
        raise ValueError(msg)
    return bytes([_DER_OID_TAG, len(content)]) + bytes(content)
