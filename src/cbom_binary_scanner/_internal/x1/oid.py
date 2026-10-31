"""DER encoding of dotted OIDs (X.690 §8.19), used by `native/oid_scanner.py`.

An OID has exactly one DER encoding, so no materializer is needed.
- First two arcs: `40*arc1 + arc2`; later arcs: base-128 with continuation bits.
- Only short-form lengths; no crypto OID approaches 128 bytes.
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
    """DER TLV (tag 0x06, length, content) for a dotted OID such as `"1.2.840.113549.1.1.1"`."""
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
