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

from cbom_binary_scanner._internal.x1.group_profiles import GROUP_PROFILES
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


_SCANNED_PROFILES = ALL_PROFILES + GROUP_PROFILES
_YARA_RULES_SOURCE = _build_yara_source(_SCANNED_PROFILES)
_COMPILED = yara.compile(source=_YARA_RULES_SOURCE) if _YARA_RULES_SOURCE else None
_RULE_NAME_TO_OWNER: dict[str, tuple[str, str]] = {
    _rule_name(profile.registry_ref, marker.name): (profile.registry_ref, marker.name)
    for profile in _SCANNED_PROFILES
    for marker in profile.fixed_byte_markers
}


# Initial values that two hash families share byte for byte (RFC 7693 section
# 2.6: BLAKE2b's IV is SHA-512's, BLAKE2s's is SHA-256's). Such a marker proves
# only "one of the two", so it is withdrawn when the file shows the BLAKE2
# message schedule and does not show the SHA-2 round constants, which no real
# SHA-2 implementation can do without: K{256}/K{512} are a data table the
# compression loop indexes, and the compression profiles carry them.
_SHARED_IV_OWNER: dict[tuple[str, str], tuple[str, str]] = {
    ("sha-256", "initial_hash"): ("blake2-compression", "sha256-compression"),
    ("sha-512", "initial_hash"): ("blake2-compression", "sha512-compression"),
}


def _withdraw_shared_ivs(hits: list[ConstantHit]) -> list[ConstantHit]:
    refs = {hit.registry_ref for hit in hits}
    return [
        hit
        for hit in hits
        if not (
            (rule := _SHARED_IV_OWNER.get((hit.registry_ref, hit.marker_name))) is not None
            and rule[0] in refs
            and rule[1] not in refs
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
    return tuple(_withdraw_shared_ivs(hits))
