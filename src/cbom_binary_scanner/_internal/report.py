"""Plain-text report of one or more scans, for people.

Built from the same `CbomDocument` as the CycloneDX output, so they always agree.
"""

from __future__ import annotations

import textwrap
from collections.abc import Sequence
from dataclasses import dataclass

from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument

_WIDTH = 78

# Risk bands from the NIST PQC security category the classifier assigns
# (`cbom/crypto_registry.py`). Category 0 covers both what a quantum computer
# breaks (RSA, ECC, DH) and what is already broken classically (MD5, SHA-1).
_BANDS = (
    ("CRITICAL", "broken by quantum computers or already broken today - replace"),
    ("REVIEW", "reduced security margin - plan to upgrade"),
    ("OK", "meets NIST category 3 or above"),
    ("UNCLASSIFIED", "found, but no security level is recorded for it"),
)


def _band(component: CbomComponent) -> str:
    level = component.nist_quantum_security_level
    if level is None:
        return "UNCLASSIFIED"
    if level == 0:
        return "CRITICAL"
    return "REVIEW" if level < 3 else "OK"


@dataclass(frozen=True)
class ScannedArtifact:
    path: str
    document: CbomDocument | None
    files_scanned: int = 0
    error: str | None = None


def _rule(char: str = "=") -> str:
    return char * _WIDTH


def _wrap(text: str, indent: str) -> list[str]:
    return textwrap.wrap(text, _WIDTH, initial_indent=indent, subsequent_indent=indent) or [indent]


def _component_lines(c: CbomComponent, detailed: bool, max_locations: int) -> list[str]:
    head = f"  [{_band(c)}] {c.name}"
    meta = [f"type={c.primitive or c.asset_type}", f"confidence={c.confidence}"]
    if c.nist_quantum_security_level is not None:
        meta.append(f"NIST level={c.nist_quantum_security_level}")
    if c.classical_security_level is not None:
        meta.append(f"classical bits={c.classical_security_level}")
    lines = [head, *_wrap(", ".join(meta), "      ")]
    details = []
    if c.mode or c.padding:
        details.append(f"mode/padding: {c.mode or '-'} / {c.padding or '-'}")
    if c.curve:
        details.append(f"curve: {c.curve}")
    if c.oid:
        details.append(f"OID: {c.oid}")
    if c.related_material_size_bits:
        details.append(f"key size: {c.related_material_size_bits} bits")
    if c.certificate_subject_name:
        details.append(f"certificate: {c.certificate_subject_name}")
        if c.certificate_not_valid_after:
            details.append(f"valid until: {c.certificate_not_valid_after}")
    if c.harvest_now_decrypt_later:
        details.append("harvest-now-decrypt-later exposure: data protected today is at risk")
    if c.migration_replacement:
        details.append(f"migrate to: {c.migration_replacement}")
    for d in details:
        lines.extend(_wrap(d, "      "))
    if detailed and c.occurrences:
        evidence = sorted({o.evidence_type or "-" for o in c.occurrences})
        tiers = sorted({o.producer_module or "-" for o in c.occurrences})
        lines.extend(
            _wrap(
                f"evidence: {len(c.occurrences)} occurrence(s); kinds: {', '.join(evidence)}; "
                f"produced by: {', '.join(tiers)}",
                "      ",
            )
        )
        for o in c.occurrences[:max_locations]:
            where = o.location
            if o.symbol:
                where += f" (in {o.symbol})"
            if o.offset is not None:
                where += f" @0x{o.offset:x}"
            if o.line is not None:
                where += f" line {o.line}"
            lines.extend(_wrap(f"- {where}", "        "))
        if len(c.occurrences) > max_locations:
            lines.append(f"        ... and {len(c.occurrences) - max_locations} more")
    return lines


def render_report(
    artifacts: Sequence[ScannedArtifact],
    *,
    generated_at: str,
    tool_version: str,
    detailed: bool = True,
    max_locations: int = 5,
) -> str:
    out: list[str] = [
        _rule(),
        "CRYPTOGRAPHY SCAN REPORT".center(_WIDTH),
        _rule(),
        f"Generated : {generated_at}",
        f"Tool      : cbom-binary-scanner {tool_version}",
        f"Artifacts : {len(artifacts)}",
        "",
    ]

    # Overall summary across everything scanned.
    totals = {name: 0 for name, _ in _BANDS}
    for a in artifacts:
        for c in a.document.components if a.document else ():
            totals[_band(c)] += 1
    out += ["SUMMARY", _rule("-")]
    out += [f"  {name:<13} {totals[name]:>5}   {desc}" for name, desc in _BANDS]
    failed = [a for a in artifacts if a.error]
    incomplete = [a for a in artifacts if a.document and a.document.aggregate == "incomplete"]
    out.append(f"  {'Scan errors':<13} {len(failed):>5}")
    out.append(f"  {'Incomplete':<13} {len(incomplete):>5}   some content could not be analysed")
    out.append("")

    for a in artifacts:
        out += [_rule(), f"ARTIFACT: {a.path}", _rule()]
        if a.error or a.document is None:
            out += [f"  Could not be scanned: {a.error}", ""]
            continue
        doc = a.document
        out.append(f"  Files examined : {a.files_scanned}")
        out.append(
            "  Completeness   : "
            + (
                "INCOMPLETE - see coverage gaps below"
                if doc.aggregate == "incomplete"
                else "no known gaps (a static scan cannot prove nothing else is present)"
            )
        )
        out.append(f"  Findings       : {len(doc.components)}")
        out.append("")
        if not doc.components:
            out += ["  No cryptography found.", ""]
        for name, desc in _BANDS:
            group = [c for c in doc.components if _band(c) == name]
            if not group:
                continue
            out += [f"{name} - {desc} ({len(group)})", _rule("-")]
            for c in sorted(group, key=lambda c: c.name.lower()):
                out += _component_lines(c, detailed, max_locations)
                out.append("")
        gaps = [g for g in doc.coverage if g.gap]
        notes = [n for n in doc.coverage if not n.gap]
        if gaps:
            out += [f"COVERAGE GAPS - not analysed or cut short ({len(gaps)})", _rule("-")]
            for g in gaps:
                out += _wrap(f"- {g.flag}: {g.detail}" if g.detail else f"- {g.flag}", "  ")
            out.append("")
        if notes and detailed:
            out += [f"SCAN NOTES ({len(notes)})", _rule("-")]
            for n in notes:
                out += _wrap(f"- {n.flag}: {n.detail}" if n.detail else f"- {n.flag}", "  ")
            out.append("")

    out += [
        _rule(),
        "HOW TO READ THIS",
        _rule("-"),
        *_wrap(
            "Confidence combines usage and corroboration. Usage sets the start and the "
            "ceiling: called or seen running starts high; referenced or linked (the "
            "binary names the API) starts medium; instruction context in executable "
            "code (CPU crypto instructions, constants as operands) or no code evidence "
            "starts low. Each further independent detection lane raises it one step, "
            "up to the ceiling: only a call, a runtime observation or parsed "
            "configuration reaches very_high, and instruction context never rises "
            "above medium. Each finding lists where it was seen so it can be checked "
            "by hand.",
            "  ",
        ),
        *_wrap(
            "A finding means the cryptography is present in the file, not that it is "
            "used at run time. Coverage gaps list what the scan could not read, so an "
            "absence there is not evidence of no cryptography.",
            "  ",
        ),
        _rule(),
    ]
    return "\n".join(out) + "\n"
