"""Generates `x1/curves_generated.py` from the vendored std-curves snapshot.

Phase 2 of `docs/plans/x1-knowledge-base-expansion.md`. Run by hand after a
new snapshot lands; the generated module is checked in, so nobody needs to
run this to review a change or to build the package.

    python scripts/generate_curves.py            # regenerate
    python scripts/generate_curves.py --check    # fail if the file is stale

What it does beyond transcription:

- **Deduplicates by parameters, not by name.** P-256, secp256r1 and
  prime256v1 are one curve with one parameter set; the upstream database
  lists them separately because three bodies published them. Merging them
  keeps every standard name as an alias and both OIDs, while scanning the
  parameters once.
- **Picks a canonical name deterministically** (NIST > SECG > X9.62 >
  Brainpool > everything else, then alphabetically), so regenerating from an
  unchanged snapshot produces a byte-identical file.
- **Assigns a scan tier.** See `schema.CurveScanTier`: cost is linear in
  patterns and measured, so only curves real software deploys are scanned by
  default.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_ROOT = REPO_ROOT / "vendor" / "std-curves"
OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "curves_generated.py"

# Curves that appear in deployed software — TLS/X.509 (the NIST and Brainpool
# families), Bitcoin/Ethereum and SSH (secp256k1), modern protocols
# (Curve25519/448, Ed25519/448), Chinese national standards (SM2), and the
# French ANSSI curve. Everything else is `EXTENDED`: named and OID-matched,
# parameters carried, but kept out of the default scan path so N3b's cost
# stays proportional to what is actually found in the field.
#
# Matched against every alias of a deduplicated curve, so listing "P-256" is
# enough to cover secp256r1 and prime256v1.
PRIMARY_CURVE_NAMES = frozenset(
    {
        "P-192",
        "P-224",
        "P-256",
        "P-384",
        "P-521",
        "secp256k1",
        "secp192k1",
        "secp224k1",
        "brainpoolP160r1",
        "brainpoolP192r1",
        "brainpoolP224r1",
        "brainpoolP256r1",
        "brainpoolP320r1",
        "brainpoolP384r1",
        "brainpoolP512r1",
        "Curve25519",
        "Curve448",
        "Ed25519",
        "Ed448",
        "sm2p256v1",
        "FRP256v1",
    }
)

# Canonical-name preference, most authoritative first. Ties inside a category
# break alphabetically — determinism matters more than taste here, since a
# non-deterministic choice would produce spurious diffs on every regeneration.
_CATEGORY_RANK = (
    "nist",
    "secg",
    "x962",
    "brainpool",
    "x963",
    "anssi",
    "oscaa",
    "gost",
    "wtls",
    "oakley",
    "nums",
    "bls",
    "bn",
    "mnt",
    "other",
)

# Parameters worth carrying. Cofactor is excluded deliberately: it is 1 or a
# very small integer for nearly every standard curve, so as a byte pattern it
# would match everywhere and mean nothing.
_PARAMETER_ORDER = ("p", "a", "b", "c", "d", "gx", "gy", "n")


@dataclass(frozen=True)
class _Curve:
    name: str
    aliases: tuple[str, ...]
    categories: tuple[str, ...]
    oids: tuple[str, ...]
    form: str
    field_type: str
    field_bits: int | None
    parameters: tuple[tuple[str, int, bool], ...]  # (name, value, is_modulus)
    scan_tier: str


def latest_snapshot() -> Path:
    dated = sorted(p for p in VENDOR_ROOT.iterdir() if p.is_dir())
    if not dated:
        msg = f"no vendored snapshot under {VENDOR_ROOT}; run scripts/vendor_fetch.py"
        raise SystemExit(msg)
    return dated[-1]


def parse_int(raw: object) -> int | None:
    """std-curves stores integers as hex strings, sometimes signed, sometimes
    wrapped in `{"raw": ...}`, and extension/tower fields store coefficient
    *vectors* instead. `None` means "not a plain integer" — the caller turns
    that into `IDENTITY_ONLY` rather than guessing a value."""
    value = raw.get("raw") if isinstance(raw, dict) else raw
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    negative = text.startswith("-")
    if negative:
        text = text[1:]
    try:
        number = int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None
    return -number if negative else number


def _identity_key(curve: dict[str, object], parameters: dict[str, int | None]) -> str:
    """Two entries describe the same curve when their field, parameters and
    generator agree. Built as a string so unparsable pieces (extension-field
    coefficient vectors) still participate rather than collapsing distinct
    curves together."""
    field = curve.get("field")
    if isinstance(field, dict) and field.get("type") == "Prime":
        # Compare the modulus numerically, never as text. Categories disagree
        # about leading zeros in their hex ("0x1000..." vs "0x01000..."), which
        # as strings look like different curves: measured, this alone split
        # eight binary curves into duplicate entries (B-233 from NIST and
        # sect233r1 from SECG are one curve) and was caught only by
        # cross-checking curve OIDs against OpenSSL's name table.
        field_part = f"Prime:{parse_int(field.get('p'))}"
    else:
        field_part = json.dumps(field, sort_keys=True)
    generator = curve.get("generator") or {}
    gx = parse_int(generator.get("x") if isinstance(generator, dict) else None)
    gy = parse_int(generator.get("y") if isinstance(generator, dict) else None)
    order = parse_int(curve.get("order"))
    params = ";".join(f"{k}={parameters[k]}" for k in sorted(parameters))
    return f"{field_part}|{params}|{gx}|{gy}|{order}"


def _canonical_name(entries: list[tuple[str, str]]) -> str:
    def rank(item: tuple[str, str]) -> tuple[int, str]:
        name, category = item
        try:
            return (_CATEGORY_RANK.index(category), name)
        except ValueError:
            return (len(_CATEGORY_RANK), name)

    return sorted(entries, key=rank)[0][0]


def collect(snapshot: Path) -> list[_Curve]:
    grouped: dict[str, list[tuple[dict[str, object], str]]] = defaultdict(list)
    for path in sorted(snapshot.glob("*/curves.json")):
        category = path.parent.name
        document = json.loads(path.read_text(encoding="utf-8"))
        for curve in document["curves"]:
            raw_params = curve.get("params") or {}
            parameters = {k: parse_int(v) for k, v in raw_params.items()}
            grouped[_identity_key(curve, parameters)].append((curve, category))

    curves: list[_Curve] = []
    for members in grouped.values():
        names = [(str(curve["name"]), category) for curve, category in members]
        canonical = _canonical_name(names)
        aliases = tuple(sorted({name for name, _ in names}))
        categories = tuple(sorted({category for _, category in members}))
        oids = tuple(sorted({str(curve["oid"]) for curve, _ in members if curve.get("oid")}))

        first = members[0][0]
        field = first.get("field") or {}
        field_type = str(field.get("type")) if isinstance(field, dict) else "Unknown"
        field_bits_raw = field.get("bits") if isinstance(field, dict) else None
        field_bits = field_bits_raw if isinstance(field_bits_raw, int) else None

        values: dict[str, int] = {}
        unparsable = False
        if isinstance(field, dict) and field_type == "Prime":
            prime = parse_int(field.get("p"))
            if prime is not None:
                values["p"] = prime
        raw_parameters = first.get("params")
        parameter_items = raw_parameters.items() if isinstance(raw_parameters, dict) else ()
        for key, raw in parameter_items:
            parsed = parse_int(raw)
            if parsed is None:
                unparsable = True
                continue
            values[str(key)] = parsed
        generator = first.get("generator") or {}
        if isinstance(generator, dict):
            for axis, key in (("x", "gx"), ("y", "gy")):
                parsed = parse_int(generator.get(axis))
                if parsed is not None:
                    values[key] = parsed
        order = parse_int(first.get("order"))
        if order is not None:
            values["n"] = order

        parameters_out = tuple(
            (name, values[name], name == "p") for name in _PARAMETER_ORDER if name in values
        )

        if unparsable or not parameters_out:
            tier = "IDENTITY_ONLY"
        elif PRIMARY_CURVE_NAMES.intersection(aliases):
            tier = "PRIMARY"
        else:
            tier = "EXTENDED"

        curves.append(
            _Curve(
                name=canonical,
                aliases=aliases,
                categories=categories,
                oids=oids,
                form=str(first.get("form") or "Unknown"),
                field_type=field_type,
                field_bits=field_bits,
                parameters=parameters_out,
                scan_tier=tier,
            )
        )

    curves.sort(key=lambda c: c.name)
    return curves


def render(curves: list[_Curve], snapshot: Path) -> str:
    snapshot_label = f"vendor/std-curves/{snapshot.name}"
    primary = sum(1 for c in curves if c.scan_tier == "PRIMARY")
    extended = sum(1 for c in curves if c.scan_tier == "EXTENDED")
    identity = sum(1 for c in curves if c.scan_tier == "IDENTITY_ONLY")

    lines = [
        '"""Standard curve parameters — GENERATED, do not edit by hand.',
        "",
        f"Source: {snapshot_label} (J08nY/std-curves, MIT), regenerated by",
        "`scripts/generate_curves.py`. Edit the generator or vendor a newer",
        "snapshot; a hand edit here is overwritten on the next run and is caught",
        "by `--check` in CI.",
        "",
        f"{len(curves)} mathematically distinct curves, deduplicated from the",
        "upstream entries (the same curve is published under several names by",
        "several bodies — P-256, secp256r1 and prime256v1 are one curve).",
        "",
        f"Scan tiers: {primary} PRIMARY, {extended} EXTENDED, {identity} IDENTITY_ONLY",
        "— see `schema.CurveScanTier` for why identity coverage and scanning",
        "coverage are deliberately different sizes.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from cbom_binary_scanner._internal.x1.schema import (",
        "    BigIntegerConstant,",
        "    CurveScanTier,",
        "    StandardCurve,",
        ")",
        "",
        f'_SOURCE = "{snapshot_label}"',
        "",
        "ALL_STANDARD_CURVES: tuple[StandardCurve, ...] = (",
    ]

    for curve in curves:
        lines.append("    StandardCurve(")
        lines.append(f"        name={curve.name!r},")
        lines.append(f"        aliases={_render_tuple(curve.aliases)},")
        lines.append(f"        categories={_render_tuple(curve.categories)},")
        lines.append(f"        oids={_render_tuple(curve.oids)},")
        lines.append(f"        form={curve.form!r},")
        lines.append(f"        field_type={curve.field_type!r},")
        lines.append(f"        field_bits={curve.field_bits!r},")
        if curve.parameters:
            lines.append("        parameters=(")
            for name, value, is_modulus in curve.parameters:
                modulus = ", is_modulus=True" if is_modulus else ""
                lines.append(
                    f"            BigIntegerConstant(name={name!r}, value={value}{modulus}),"
                )
            lines.append("        ),")
        else:
            lines.append("        parameters=(),")
        lines.append(f"        scan_tier=CurveScanTier.{curve.scan_tier},")
        lines.append("        source=_SOURCE,")
        lines.append("    ),")

    lines.extend(
        [
            ")",
            "",
            "",
            "CURVES_BY_NAME: dict[str, StandardCurve] = {",
            "    alias: curve for curve in ALL_STANDARD_CURVES for alias in curve.aliases",
            "}",
            "",
            "CURVES_BY_OID: dict[str, StandardCurve] = {",
            "    oid: curve for curve in ALL_STANDARD_CURVES for oid in curve.oids",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def _render_tuple(values: tuple[str, ...]) -> str:
    if not values:
        return "()"
    if len(values) == 1:
        return f"({values[0]!r},)"
    inner = ", ".join(repr(v) for v in values)
    return f"({inner})"


def ruff_format(source: str) -> str:
    """Runs the rendered module through `ruff format` before it is written.

    Without this the generator and the formatter disagree permanently: `make
    format` reflows the generated file, and `--check` then reports it stale
    on a snapshot that never changed. Formatting here makes the generated
    output a fixed point of both tools. If ruff is unavailable the raw
    rendering is returned — the file is still valid Python, and CI's own
    format check is what would catch the difference.
    """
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
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the checked-in file matches a fresh generation; do not write",
    )
    args = parser.parse_args(argv)

    snapshot = latest_snapshot()
    curves = collect(snapshot)
    rendered = ruff_format(render(curves, snapshot))

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date ({len(curves)} curves)")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    tiers = {
        tier: sum(1 for c in curves if c.scan_tier == tier)
        for tier in sorted({c.scan_tier for c in curves})
    }
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT)}: {len(curves)} curves {tiers}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
