"""Compiles `x1/compiled.py` — the knowledge base's scan-facing tables.

Phase 4 of `docs/plans/x1-knowledge-base-expansion.md`: "one authoring action
-> every downstream artifact". Phases 0-3 vendored and verified a large body
of identity and parameter data (1,348 OIDs, 194 curves) and then stopped at
the module boundary — nothing in `src/` imported either generated module, so
the scanners still saw only the 39 hand-authored profiles. This script is the
join.

What it fuses, and the precedence between the tiers:

1. `x1/profiles.py` — hand-authored, corpus-confirmed. Always wins: a profile
   is the single source of truth for any identity it claims.
2. `x1/curves_generated.py` — std-curves parameters. Supplies the curve
   constants a profile does *not* already carry (this is what finally closes
   the documented `secp384r1`/`secp521r1` `b`-coefficient gap), and scans the
   PRIMARY tier only, per `CurveScanTier`'s own measured rationale.
3. `x1/identity_generated.py` — OpenSSL `objects.txt`. Supplies OIDs under
   registered *cryptographic* arcs that no profile claims.

Three rules keep tier 3 from turning the OID scanner into a noise generator,
and each is structural rather than a matter of taste:

- **Arc membership.** An OID is admitted only from an arc a standards body
  allocated to cryptographic algorithms (`_CRYPTO_ARCS` below, each cited).
  `objects.txt` is mostly X.500 attributes, PKIX extensions and policy
  identifiers; `commonName` in a certificate is not a crypto finding.
- **Leaf only.** An OID that is a strict dotted prefix of another entry is an
  arc node, not an algorithm — `2.16.840.1.101.3.4` is "nistAlgorithms", and
  its DER bytes are a prefix of every NIST algorithm OID's, so scanning it
  would fire on all of them under a meaningless name.
- **Minimum length.** Entries below `_MIN_OID_CONTENT_BYTES` content octets
  are not scanned. The bound that matters is the length of the *whole* TLV
  match, not of the content: a match must reproduce the tag and the length
  octet too, so 3 content octets is a 5-byte exact match, or one chance
  occurrence per ~10^12 bytes of random data. An earlier draft of this
  script set the floor at 5 content octets by reasoning about content
  alone, and silently dropped Ed25519, Ed448, X25519 and X448 — every one
  of the `1.3.101` arc's OIDs encodes to exactly 3 content octets. The
  corpus test caught it; the threshold is stated in TLV terms now so the
  same mistake cannot be made by inspection.

And one rule that applies to every tier — the existing refuse-to-over-specify
guard, extended from symbols to OIDs: an OID two profiles claim may not make a
specific-algorithm claim. This is not hypothetical. `modp-group-14` and
`modp-group-16` both carry `1.2.840.113549.1.3.1` (`dhKeyAgreement`), which
names the *scheme*, not the group — so before this script, a binary embedding
that OID was reported as specifically MODP-14 *and* specifically MODP-16.
Now it resolves to the family both profiles share.

    python scripts/compile_x1.py            # regenerate
    python scripts/compile_x1.py --check    # fail if stale
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.x1.curves_generated import (  # noqa: E402
    ALL_STANDARD_CURVES,
)
from cbom_binary_scanner._internal.x1.identity_generated import ALL_OIDS  # noqa: E402
from cbom_binary_scanner._internal.x1.oid import oid_to_der  # noqa: E402
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES  # noqa: E402
from cbom_binary_scanner._internal.x1.schema import (  # noqa: E402
    BigIntegerConstant,
    CurveScanTier,
    DetectionProfile,
    QuantumRisk,
    StandardCurve,
)
from cbom_binary_scanner._internal.x1.symbols_generated import HARVESTED_SYMBOLS  # noqa: E402

# Every curve in the PRIMARY set is a discrete-log construction, so Shor's
# algorithm breaks all of them. Not a per-curve judgement call.
_QUANTUM_RISK_ECC = QuantumRisk.BROKEN

OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "compiled.py"

# Arcs a standards body allocated specifically to cryptographic algorithms.
# Each is a registered allocation, not a guess about what the names look
# like: the label is the registering body's own name for the arc.
_CRYPTO_ARCS: tuple[tuple[str, str], ...] = (
    ("1.0.9797", "ISO/IEC 9797 — MAC algorithms"),
    ("1.0.10118", "ISO/IEC 10118 — hash functions"),
    ("1.2.156.10197", "GM/T — Chinese commercial cryptography (SM2/SM3/SM4)"),
    ("1.2.392.200011.61.1.1", "NTT — Camellia"),
    ("1.2.410.200004", "KISA — SEED/HAS-160"),
    ("1.2.643.2.2", "GOST R 34.10-2001 / CryptoPro"),
    ("1.2.643.7.1", "GOST R 34.10-2012 / TC26"),
    ("1.2.840.10040", "ANSI X9.57 — DSA"),
    ("1.2.840.10045", "ANSI X9.62 — ECDSA and prime/characteristic-2 curves"),
    ("1.2.840.10046", "ANSI X9.42 — Diffie-Hellman"),
    ("1.2.840.113549.1.1", "RFC 8017 / PKCS#1 — RSA signature and encryption schemes"),
    ("1.2.840.113549.1.3", "PKCS#3 — Diffie-Hellman key agreement"),
    ("1.2.840.113549.1.5", "RFC 8018 / PKCS#5 — password-based KDFs"),
    ("1.2.840.113549.2", "PKCS — digestAlgorithm (MD2/MD4/MD5, HMAC-SHA*)"),
    ("1.2.840.113549.3", "PKCS — encryptionAlgorithm (RC2/RC4/DES/3DES)"),
    ("1.3.6.1.5.5.8.1", "RFC 2857 — HMAC algorithms for ISAKMP"),
    ("1.3.14.3.2", "OIW secsig — DES modes, SHA-1, DSA-with-SHA"),
    ("1.3.101", "IETF thawte arc — Ed25519/Ed448/X25519/X448"),
    ("1.3.132.0", "SECG SEC 2 — recommended elliptic curve domain parameters"),
    ("1.3.36.3", "TeleTrusT — RIPEMD and brainpool curves"),
    ("2.16.840.1.101.3.4", "NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA"),
)

# 3 content octets = a 5-byte exact TLV match. See the admission rules in
# the module docstring for why this is measured against the TLV and not the
# content, and what breaks when it is not.
_MIN_OID_CONTENT_BYTES = 3

# A curve parameter smaller than this is a tiny integer (Curve25519's
# `a` = 486662 is three bytes) that occurs constantly in unrelated data.
# Same guard the plan states for short byte markers, applied by bit length.
_MIN_SCANNED_BIT_LENGTH = 64

_FORM_TO_FAMILY = {
    "Weierstrass": "weierstrass-curve",
    "Montgomery": "montgomery-curve",
    "TwistedEdwards": "twisted-edwards-curve",
    "Edwards": "edwards-curve",
}


def _profile_for_curve(curve: StandardCurve) -> DetectionProfile | None:
    """The hand-authored profile that already owns this curve, if any.

    Matched on OID first (exact and unambiguous) and on name/alias second,
    so that a curve the catalog knows by three names does not enter the
    scan set a second time under a different `registry_ref` and get
    reported twice for one finding.
    """
    curve_oids = set(curve.oids)
    names = {n.lower() for n in (curve.name, *curve.aliases)}
    for profile in ALL_PROFILES:
        if curve_oids & set(profile.oids):
            return profile
        if profile.registry_ref.lower() in names:
            return profile
    return None


def build_curve_scan_profiles() -> tuple[tuple[DetectionProfile, ...], dict[str, int]]:
    """PRIMARY-tier curves as scannable profiles, carrying only the
    parameters the existing hand-authored profiles do not already scan."""
    compiled: list[DetectionProfile] = []
    stats = {"curves": 0, "constants": 0, "reused_refs": 0, "new_refs": 0}
    for curve in sorted(ALL_STANDARD_CURVES, key=lambda c: c.name):
        if curve.scan_tier is not CurveScanTier.PRIMARY:
            continue
        owner = _profile_for_curve(curve)
        ref = owner.registry_ref if owner is not None else curve.name.lower()
        already = {c.name for c in owner.big_integer_constants} if owner is not None else set()
        constants = tuple(
            c
            for c in curve.parameters
            if c.name not in already and c.value.bit_length() >= _MIN_SCANNED_BIT_LENGTH
        )
        if not constants:
            continue
        stats["curves"] += 1
        stats["constants"] += len(constants)
        stats["reused_refs" if owner is not None else "new_refs"] += 1
        compiled.append(
            DetectionProfile(
                registry_ref=ref,
                family=_FORM_TO_FAMILY[curve.form],
                quantum_risk=_QUANTUM_RISK_ECC,
                symbols=(),
                oids=(),  # carried by the OID index instead — scanned once, not per profile
                big_integer_constants=constants,
                fixed_byte_markers=(),
                sources=(curve.source,),
            )
        )
    return tuple(compiled), stats


def build_oid_index() -> tuple[dict[bytes, tuple[str, str, str]], dict[str, int]]:
    """DER content octets -> (dotted oid, registry_ref, source).

    Claims are collected per OID across all three tiers first, then resolved,
    so a collision is visible at resolution time rather than decided by
    whichever tier happened to be iterated last.
    """
    claims: dict[str, list[tuple[str, str, str]]] = defaultdict(list)  # oid -> (ref, family, src)

    for profile in ALL_PROFILES:
        for oid in profile.oids:
            claims[oid].append((profile.registry_ref, profile.family, "profile"))

    for curve in ALL_STANDARD_CURVES:
        owner = _profile_for_curve(curve)
        if owner is not None:
            continue  # tier 1 already owns this identity
        family = _FORM_TO_FAMILY.get(curve.form, "elliptic-curve")
        for oid in curve.oids:
            claims[oid].append((curve.name.lower(), family, "std-curves"))

    arc_labels = dict(_CRYPTO_ARCS)
    all_dotted = {entry.oid for entry in ALL_OIDS}
    for entry in ALL_OIDS:
        if entry.oid in claims or entry.short_name is None:
            continue
        arc = _matching_arc(entry.oid)
        if arc is None:
            continue
        if any(other.startswith(entry.oid + ".") for other in all_dotted):
            continue  # an arc node, not an algorithm
        claims[entry.oid].append(
            (_registry_ref_for(entry.short_name), "", f"objects.txt:{arc_labels[arc]}")
        )

    index: dict[bytes, tuple[str, str, str]] = {}
    stats = {"total": 0, "profile": 0, "std-curves": 0, "objects.txt": 0, "collisions": 0}
    for oid, entries in sorted(claims.items()):
        der = oid_to_der(oid)
        content = der[2:]
        if len(content) < _MIN_OID_CONTENT_BYTES:
            continue
        refs = {ref for ref, _, _ in entries}
        if len(refs) == 1:
            ref, _, source = entries[0]
        else:
            families = {family for _, family, _ in entries if family}
            if len(families) != 1:
                continue  # claimed by unrelated identities: no honest claim to make
            ref = next(iter(families))
            source = "collision:" + "+".join(sorted(refs))
            stats["collisions"] += 1
        index[content] = (oid, ref, source)
        stats["total"] += 1
        stats[source.split(":")[0]] = stats.get(source.split(":")[0], 0) + 1
    return index, stats


def _registry_ref_for(short_name: str) -> str:
    """OpenSSL's short name, normalised into this project's ref vocabulary.

    The only transformation is dropping a leading `id-`, which is an ASN.1
    naming convention meaning "object identifier for" rather than part of
    the algorithm's name. Keeping it would put two spellings of the same
    algorithm into the output: the hand-authored profile for FIPS 205's
    128s parameter set is `slh-dsa-sha2-128s`, and its eleven siblings
    would have arrived from `objects.txt` as `id-slh-dsa-sha2-128f` and so
    on — one family reported under two naming schemes, which the CBOM
    emitter would then have no way to reconcile.
    """
    name = short_name.lower()
    return name[3:] if name.startswith("id-") else name


def _matching_arc(oid: str) -> str | None:
    for arc, _ in _CRYPTO_ARCS:
        if oid == arc or oid.startswith(arc + "."):
            return arc
    return None


def build_symbol_index() -> tuple[dict[str, str], frozenset[str], dict[str, int]]:
    """Symbol -> registry_ref, with the multiply-claimed set excluded.

    `native/api_markers.py` computes this at import time today. Moving it
    here changes nothing about the rule — a symbol two profiles list is
    still excluded — but makes the excluded set *reviewable in a diff*
    instead of a runtime property nobody can see.
    """
    owners: dict[str, set[str]] = defaultdict(set)
    for profile in ALL_PROFILES:
        for symbol in profile.symbols:
            owners[symbol].add(profile.registry_ref)
    attributed = {s: next(iter(r)) for s, r in sorted(owners.items()) if len(r) == 1}
    ambiguous = frozenset(s for s, r in owners.items() if len(r) > 1)
    # W1: corpus-harvested attributions fill in beneath the profiles. A
    # profile's own claim always wins, and a symbol the profiles found
    # ambiguous stays excluded — the harvest never overrides a curated rule.
    harvested = 0
    for marker, registry_ref, _libraries, _label in HARVESTED_SYMBOLS:
        if marker not in owners:
            attributed[marker] = registry_ref
            harvested += 1
    attributed = dict(sorted(attributed.items()))
    return (
        attributed,
        ambiguous,
        {"attributed": len(attributed), "ambiguous": len(ambiguous), "harvested": harvested},
    )


def _render_constant(constant: BigIntegerConstant) -> str:
    return (
        f"BigIntegerConstant(name={constant.name!r}, value={constant.value},"
        f" is_modulus={constant.is_modulus})"
    )


def render(
    curve_profiles: tuple[DetectionProfile, ...],
    oid_index: dict[bytes, tuple[str, str, str]],
    symbols: dict[str, str],
    ambiguous: frozenset[str],
) -> str:
    lines = [
        '"""The compiled X1 scan tables — GENERATED, do not edit by hand.',
        "",
        "Built by `scripts/compile_x1.py` from `profiles.py`, `curves_generated.py`",
        "and `identity_generated.py`. See that script's docstring for the precedence",
        "between the three tiers and the three admission rules that keep the OID",
        "index free of non-cryptographic identifiers.",
        "",
        "Consumed by `native/oid_scanner.py`, `native/bignum_scanner.py` (via",
        "`pipeline.py`) and `native/api_markers.py`.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from cbom_binary_scanner._internal.x1.schema import (",
        "    BigIntegerConstant,",
        "    DetectionProfile,",
        "    OidAttribution,",
        "    QuantumRisk,",
        ")",
        "",
        "# DER content octets (tag and length stripped — the scanner recovers the",
        "# length from the buffer) -> what a match for them means.",
        "OID_SCAN_INDEX: dict[bytes, OidAttribution] = {",
    ]
    for content, (oid, ref, source) in sorted(oid_index.items()):
        lines.append(
            f"    {content!r}: OidAttribution(oid={oid!r},"
            f" registry_ref={ref!r}, source={source!r}),"
        )
    lines += [
        "}",
        "",
        "# PRIMARY-tier standard curves, carrying only parameters the hand-authored",
        "# profiles do not already scan. Scanned alongside `ALL_PROFILES` by N3b.",
        "CURVE_SCAN_PROFILES: tuple[DetectionProfile, ...] = (",
    ]
    for profile in curve_profiles:
        lines += [
            "    DetectionProfile(",
            f"        registry_ref={profile.registry_ref!r},",
            f"        family={profile.family!r},",
            f"        quantum_risk=QuantumRisk.{profile.quantum_risk.name},",
            "        symbols=(),",
            "        oids=(),",
            "        big_integer_constants=(",
        ]
        lines += [f"            {_render_constant(c)}," for c in profile.big_integer_constants]
        lines += [
            "        ),",
            "        fixed_byte_markers=(),",
            f"        sources={profile.sources!r},",
            "    ),",
        ]
    lines += [
        ")",
        "",
        "# Symbol -> registry_ref for symbols exactly one profile claims.",
        "SYMBOL_ATTRIBUTION: dict[str, str] = {",
    ]
    lines += [f"    {s!r}: {r!r}," for s, r in sorted(symbols.items())]
    lines += [
        "}",
        "",
        "# Claimed by two or more profiles: a generic entry point, reported as a",
        "# marker but never attributed to a specific algorithm.",
        "AMBIGUOUS_SYMBOLS: frozenset[str] = frozenset(",
        f"    {sorted(ambiguous)!r}",
        ")",
        "",
    ]
    return "\n".join(lines)


def ruff_format(source: str) -> str:
    try:
        completed = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
            input=source.encode("utf-8"),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return source
    return completed.stdout.decode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the file is up to date")
    args = parser.parse_args(argv)

    curve_profiles, curve_stats = build_curve_scan_profiles()
    oid_index, oid_stats = build_oid_index()
    symbols, ambiguous, symbol_stats = build_symbol_index()
    rendered = ruff_format(render(curve_profiles, oid_index, symbols, ambiguous))

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(
        f"wrote {OUTPUT.relative_to(REPO_ROOT)}: "
        f"{oid_stats['total']} scannable OIDs "
        f"({oid_stats.get('profile', 0)} profile, {oid_stats.get('std-curves', 0)} std-curves, "
        f"{oid_stats.get('objects.txt', 0)} objects.txt, "
        f"{oid_stats['collisions']} collision-demoted); "
        f"{curve_stats['curves']} curves adding {curve_stats['constants']} constants "
        f"({curve_stats['reused_refs']} onto existing profiles, "
        f"{curve_stats['new_refs']} new); "
        f"{symbol_stats['attributed']} attributed symbols "
        f"({symbol_stats['harvested']} corpus-harvested), "
        f"{symbol_stats['ambiguous']} ambiguous"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
