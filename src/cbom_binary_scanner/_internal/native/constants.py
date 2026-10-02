"""N3 — constant scanning via YARA (architecture doc §7, Tier N3).

**Generated from X1 detection profiles, not hardcoded here.** Every profile
in ``x1/profiles.py`` that carries a ``FixedByteMarker`` (currently
``AES_256`` and ``SHA_256`` — the two most universally-embedded
symmetric/hash constants) gets one YARA rule, compiled once at import time.
This is the "signature compiler" pattern from architecture doc §13 realized
for its first downstream artifact type: one profile authoring action
produces both an N3b bignum-scanner target (for big-integer constants) and
an N3 YARA rule (for fixed-byte constants), instead of a second
hand-maintained rule source drifting out of sync with the profiles.

Still deliberately not the full 48-algorithm set a mature constant scanner
would eventually cover (see docs/native-tiers.md) — the measured ceiling for
this technique (20/48 clean, 1/48 lightly obfuscated; handoff doc §3) is the
honest reason not to overclaim from two rules or forty. Adding rule #3 is
now just adding a third profile's ``FixedByteMarker``, not touching this file.

Confidence for a hit here is capped via the Phase 1 confidence table
(``SpecificAlgorithmTier.N3_CONSTANTS``) — this module never claims more
than "the bytes matched"; the correlator decides what that's worth.
"""

from __future__ import annotations

from dataclasses import dataclass

import yara

from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.schema import DetectionProfile


def _rule_name(registry_ref: str, marker_name: str) -> str:
    # YARA rule identifiers can't contain '-'; registry_refs like
    # "aes-256-gcm" need it stripped.
    return f"{registry_ref}_{marker_name}".replace("-", "_")


def _build_yara_source(profiles: tuple[DetectionProfile, ...]) -> str:
    rules = [
        f"rule {_rule_name(profile.registry_ref, marker.name)} {{\n"
        f"    strings:\n"
        f"        $m = {{ {marker.value.hex()} }}\n"
        f"    condition:\n"
        f"        $m\n"
        f"}}"
        for profile in profiles
        for marker in profile.fixed_byte_markers
    ]
    return "\n\n".join(rules)


@dataclass(frozen=True)
class ConstantHit:
    registry_ref: str
    marker_name: str
    offset: int


_YARA_RULES_SOURCE = _build_yara_source(ALL_PROFILES)
_COMPILED = yara.compile(source=_YARA_RULES_SOURCE) if _YARA_RULES_SOURCE else None
_RULE_NAME_TO_OWNER: dict[str, tuple[str, str]] = {
    _rule_name(profile.registry_ref, marker.name): (profile.registry_ref, marker.name)
    for profile in ALL_PROFILES
    for marker in profile.fixed_byte_markers
}


# BLAKE2b's IV is SHA-512's and BLAKE2s's is SHA-256's (RFC 7693 §2.6), so their
# initial-hash markers match a BLAKE2 build. SHA-2 itself also carries a round
# constant table, which BLAKE2 does not: when a binary shows BLAKE2's message
# schedule, an IV hit counts for SHA-2 only if that table is present too.
_BLAKE2_SHARED_IVS = {"sha-256": "sha256-compression", "sha-512": "sha512-compression"}


def _drop_blake2_iv_hits(hits: list[ConstantHit]) -> list[ConstantHit]:
    refs = {hit.registry_ref for hit in hits}
    if "blake2" not in refs:
        return hits
    return [
        hit
        for hit in hits
        if not (
            hit.marker_name == "initial_hash"
            and hit.registry_ref in _BLAKE2_SHARED_IVS
            and _BLAKE2_SHARED_IVS[hit.registry_ref] not in refs
        )
    ]


def scan_constants(data: bytes) -> tuple[ConstantHit, ...]:
    if _COMPILED is None:
        return ()  # no profile currently carries a FixedByteMarker
    hits: list[ConstantHit] = []
    for match in _COMPILED.match(data=data):
        registry_ref, marker_name = _RULE_NAME_TO_OWNER[match.rule]
        for string_match in match.strings:
            for instance in string_match.instances:
                hits.append(ConstantHit(registry_ref, marker_name, instance.offset))
    return tuple(_drop_blake2_iv_hits(hits))
