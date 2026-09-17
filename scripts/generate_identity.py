"""Generates `x1/identity_generated.py` from the vendored identity snapshots.

Phase 1 of `docs/plans/x1-knowledge-base-expansion.md`. Three upstream
sources, one generated module:

- **OpenSSL `objects.txt`** -> the OID table. Its arcs are written relative to
  named parents (`identified-organization 6 1 5 5 8 1 1 : HMAC-MD5`), so this
  resolves the tree rather than reading dotted strings: only 45 of ~1,300
  entries are written absolutely. Notably it already carries the NIST CSOR
  post-quantum OIDs (ML-DSA, SLH-DSA), which the plan expected to have to
  hand-transcribe from CSOR web pages.
- **CycloneDX `cryptography-defs.json`** -> algorithm families with their
  standardisation references and variant naming patterns. The previously
  vendored enums could say whether a family name was spelled correctly;
  these say what it means and which documents define it.
- **IANA `tls-parameters-4/8.csv`** -> cipher suites and supported groups,
  with IANA's own `Recommended` column preserved as recorded data.

    python scripts/generate_identity.py            # regenerate
    python scripts/generate_identity.py --check    # fail if the file is stale
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR_ROOT = REPO_ROOT / "vendor"
OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "identity_generated.py"

# Reserved/placeholder rows IANA uses for ranges and unassigned code points.
# Kept out of the generated table because they are not names anything can be
# normalised to — a scanner reporting "Unassigned" would be reporting noise.
_IANA_NON_NAMES = ("Unassigned", "Reserved", "unassigned", "reserved")


@dataclass(frozen=True)
class _Oid:
    oid: str
    short_name: str | None
    long_name: str | None


def latest_snapshot(source: str) -> Path:
    root = VENDOR_ROOT / source
    if not root.is_dir():
        msg = f"no vendored snapshot for {source}; run scripts/vendor_fetch.py"
        raise SystemExit(msg)
    dated = sorted(p for p in root.iterdir() if p.is_dir())
    if not dated:
        msg = f"no dated snapshot under {root}"
        raise SystemExit(msg)
    return dated[-1]


def parse_openssl_objects(text: str) -> list[_Oid]:
    """Resolves `objects.txt`'s relative-arc notation into absolute OIDs.

    A line is `<arc spec> : <short name> : <long name>`, where the arc spec is
    either absolute (`1 2 840 113549`) or a previously defined name followed
    by further arcs (`rsadsi 1`). Names are registered under both their short
    and long forms because the file references parents by either. Lines with
    an empty arc spec define a NID with no OID and are skipped; `!Alias`
    registers another name for an existing OID.
    """
    by_name: dict[str, str] = {}
    entries: list[_Oid] = []
    unresolved: list[str] = []
    # `!module X` opens a naming scope: names defined inside it are referenced
    # later in their prefixed form (`X9-62_id-fieldType`), and `!global` closes
    # it. Registering only the bare name leaves 281 arcs unresolvable.
    module: str | None = None
    # `!Cname X` names the *next* object, and later arcs reference that name.
    pending_cname: str | None = None

    def key(name: str) -> str:
        """OpenSSL turns a name into a C identifier, so `-` and `_` are the
        same character to it: `!Alias secg_ellipticCurve ...` is referenced
        four lines later as `secg-ellipticCurve 6`. Matching literally leaves
        every SECG curve OID unresolvable."""
        return name.replace("-", "_").replace(".", "_")

    def register(name: str | None, oid: str) -> None:
        if not name or " " in name:
            return
        by_name.setdefault(key(name), oid)
        if module is not None:
            by_name.setdefault(key(f"{module}_{name}"), oid)

    def resolve(arc_spec: str) -> str | None:
        tokens = arc_spec.split()
        if not tokens:
            return None
        if tokens[0].isdigit():
            arcs = tokens
        else:
            parent = by_name.get(key(tokens[0]))
            if parent is None:
                return None
            arcs = parent.split(".") + tokens[1:]
        return ".".join(arcs) if all(arc.isdigit() for arc in arcs) else None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line:
            continue

        if line.startswith("!"):
            parts = line.split()
            if parts[0] == "!module" and len(parts) >= 2:
                module = parts[1]
                continue
            if parts[0] == "!global":
                module = None
                continue
            if parts[0] == "!Cname" and len(parts) >= 2:
                pending_cname = parts[1]
                continue
            # `!Alias <name> <arc spec>` *defines* a name as an OID relative to
            # a parent (`!Alias sigAlgs nistAlgorithms 3`) — it is not a rename
            # of an existing entry. Reading it as a rename silently orphans
            # every child arc underneath it: `aes`, `sigAlgs` and
            # `nistAlgorithms` are all defined this way, so AES-GCM, ML-DSA and
            # the whole NIST arc vanish from the table without any error. That
            # is precisely the failure the hard check below now prevents.
            if parts[0] == "!Alias" and len(parts) >= 3:
                oid = resolve(" ".join(parts[2:]))
                if oid is not None:
                    register(parts[1], oid)
                else:
                    unresolved.append(line)
            continue

        fields = [field.strip() for field in line.split(":")]
        if len(fields) < 2:
            continue
        arc_spec = fields[0]
        short_name = fields[1] or None
        long_name = fields[2] if len(fields) > 2 and fields[2] else None
        if not arc_spec:
            continue  # a NID with no OID — nothing to resolve

        oid = resolve(arc_spec)
        if oid is None:
            unresolved.append(line)
            continue

        for name in (short_name, long_name, pending_cname):
            register(name, oid)
        pending_cname = None
        entries.append(_Oid(oid=oid, short_name=short_name, long_name=long_name))

    if unresolved:
        # Loud, not lenient: an arc this parser cannot resolve means a
        # misunderstanding of the format, and a misunderstanding of the format
        # means a quietly incomplete OID table — the exact bug the `!Alias`
        # comment above describes, which shipped 919 of ~1,300 OIDs while
        # looking entirely healthy.
        sample = "\n  ".join(unresolved[:5])
        msg = f"{len(unresolved)} unresolved arc(s) in objects.txt; first few:\n  {sample}"
        raise SystemExit(msg)

    return entries


def parse_algorithm_families(document: dict[str, object]) -> list[dict[str, object]]:
    families: list[dict[str, object]] = []
    algorithms = document.get("algorithms")
    if not isinstance(algorithms, list):
        msg = "cryptography-defs.json has no `algorithms` array — is the snapshot correct?"
        raise SystemExit(msg)
    for entry in algorithms:
        if not isinstance(entry, dict):
            continue
        raw_standards = entry.get("standard")
        raw_variants = entry.get("variant")
        standards = tuple(
            (str(s.get("name", "")), str(s.get("url", "")))
            for s in (raw_standards if isinstance(raw_standards, list) else [])
            if isinstance(s, dict)
        )
        variants = tuple(
            (str(v.get("pattern", "")), v.get("primitive"))
            for v in (raw_variants if isinstance(raw_variants, list) else [])
            if isinstance(v, dict)
        )
        families.append(
            {
                "family": str(entry.get("family", "")),
                "standards": standards,
                "variants": variants,
            }
        )
    families.sort(key=lambda f: str(f["family"]))
    return families


def parse_iana_csv(text: str) -> list[tuple[str, str, bool, str]]:
    """Returns `(value, name, recommended, reference)` for real registrations.

    IANA marks ranges and gaps with `Unassigned`/`Reserved` rows; those carry
    a code point but no name, so they are dropped rather than emitted as
    entries something could be normalised to.
    """
    rows: list[tuple[str, str, bool, str]] = []
    for row in csv.DictReader(io.StringIO(text)):
        value = (row.get("Value") or "").strip()
        description = (row.get("Description") or "").strip()
        if not value or not description:
            continue
        if description.startswith(_IANA_NON_NAMES) or "-" in value:
            continue  # a range row, or an unassigned/reserved block
        recommended = (row.get("Recommended") or "").strip().upper() == "Y"
        reference = (row.get("Reference") or "").strip()
        rows.append((value, description, recommended, reference))
    return rows


def render(
    oids: list[_Oid],
    families: list[dict[str, object]],
    suites: list[tuple[str, str, bool, str]],
    groups: list[tuple[str, str, bool, str]],
    sources: dict[str, str],
) -> str:
    lines = [
        '"""Cryptographic identity — names, OIDs, families and TLS code points.',
        "",
        "GENERATED, do not edit by hand. Regenerate with",
        "`scripts/generate_identity.py`; CI's `generated` job fails when the",
        "checked-in copy is stale.",
        "",
        "Sources (vendored snapshots, see each MANIFEST.toml):",
    ]
    for name, path in sorted(sources.items()):
        lines.append(f"- {name}: {path}")
    lines.extend(
        [
            "",
            f"{len(oids)} OIDs, {len(families)} algorithm families, "
            f"{len(suites)} TLS cipher suites, {len(groups)} supported groups.",
            "",
            "This module is identity only: it says what a name, OID or code point",
            "*means*, never how to find one in a binary. Detection lives in the",
            "profile tables, which is why importing everything here costs nothing",
            "at scan time.",
            '"""',
            "",
            "from __future__ import annotations",
            "",
            "from cbom_binary_scanner._internal.x1.schema import (",
            "    AlgorithmFamilyDef,",
            "    AlgorithmVariant,",
            "    OidEntry,",
            "    TlsCodePoint,",
            ")",
            "",
            "ALL_OIDS: tuple[OidEntry, ...] = (",
        ]
    )
    for entry in oids:
        lines.append(
            f"    OidEntry(oid={entry.oid!r}, short_name={entry.short_name!r}, "
            f"long_name={entry.long_name!r}),"
        )
    lines.extend([")", "", "ALGORITHM_FAMILY_DEFS: tuple[AlgorithmFamilyDef, ...] = ("])
    for family in families:
        lines.append("    AlgorithmFamilyDef(")
        lines.append(f"        family={family['family']!r},")
        standards = family["standards"]
        variants = family["variants"]
        assert isinstance(standards, tuple)
        assert isinstance(variants, tuple)
        lines.append(f"        standards={standards!r},")
        if variants:
            lines.append("        variants=(")
            for pattern, primitive in variants:
                lines.append(
                    f"            AlgorithmVariant(pattern={pattern!r}, primitive={primitive!r}),"
                )
            lines.append("        ),")
        else:
            lines.append("        variants=(),")
        lines.append("    ),")

    lines.extend([")", "", "TLS_CIPHER_SUITES: tuple[TlsCodePoint, ...] = ("])
    for value, name, recommended, reference in suites:
        lines.append(
            f"    TlsCodePoint(value={value!r}, name={name!r}, "
            f"recommended={recommended!r}, reference={reference!r}),"
        )
    lines.extend([")", "", "TLS_SUPPORTED_GROUPS: tuple[TlsCodePoint, ...] = ("])
    for value, name, recommended, reference in groups:
        lines.append(
            f"    TlsCodePoint(value={value!r}, name={name!r}, "
            f"recommended={recommended!r}, reference={reference!r}),"
        )
    lines.extend(
        [
            ")",
            "",
            "",
            "# An OID may be registered under several names; first registration wins,",
            "# matching OpenSSL's own resolution order.",
            "OID_BY_DOTTED: dict[str, OidEntry] = {}",
            "for _entry in ALL_OIDS:",
            "    OID_BY_DOTTED.setdefault(_entry.oid, _entry)",
            "",
            "OID_BY_SHORT_NAME: dict[str, OidEntry] = {",
            "    entry.short_name: entry for entry in ALL_OIDS if entry.short_name",
            "}",
            "",
            "ALGORITHM_FAMILIES_BY_NAME: dict[str, AlgorithmFamilyDef] = {",
            "    family.family: family for family in ALGORITHM_FAMILY_DEFS",
            "}",
            "",
            "TLS_CIPHER_SUITES_BY_NAME: dict[str, TlsCodePoint] = {",
            "    suite.name: suite for suite in TLS_CIPHER_SUITES",
            "}",
            "",
            "TLS_GROUPS_BY_NAME: dict[str, TlsCodePoint] = {",
            "    group.name: group for group in TLS_SUPPORTED_GROUPS",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def ruff_format(source: str) -> str:
    """Same fixed-point reasoning as `generate_curves.py`: without this the
    formatter and the generator disagree forever."""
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

    openssl_dir = latest_snapshot("openssl-objects")
    cyclonedx_dir = latest_snapshot("cyclonedx-cryptography-defs")
    iana_dir = latest_snapshot("iana-tls-parameters")

    oids = parse_openssl_objects(
        (openssl_dir / "objects.txt").read_text(encoding="utf-8", errors="replace")
    )
    defs = json.loads((cyclonedx_dir / "cryptography-defs.json").read_text(encoding="utf-8"))
    families = parse_algorithm_families(defs)
    suites = parse_iana_csv((iana_dir / "tls-parameters-4.csv").read_text(encoding="utf-8"))
    groups = parse_iana_csv((iana_dir / "tls-parameters-8.csv").read_text(encoding="utf-8"))

    rendered = ruff_format(
        render(
            oids,
            families,
            suites,
            groups,
            {
                "openssl-objects": str(openssl_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
                "cyclonedx-cryptography-defs": str(cyclonedx_dir.relative_to(REPO_ROOT)).replace(
                    "\\", "/"
                ),
                "iana-tls-parameters": str(iana_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
            },
        )
    )

    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date ({len(oids)} OIDs)")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(
        f"wrote {OUTPUT.relative_to(REPO_ROOT)}: {len(oids)} OIDs, {len(families)} families, "
        f"{len(suites)} cipher suites, {len(groups)} groups"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
