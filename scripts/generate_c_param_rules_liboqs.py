"""Generate the liboqs call-site parameter rules and their tables (dossier 0025).

Inputs (vendored, pinned):
  vendor/liboqs-api-headers/<date>/<release>/   liboqs's generic and per-family headers, each
                                                family's docs/algorithms/*.yml, the CMake file
                                                naming the soname, LICENSE.txt
  vendor/qs-knowledge-base/<date>/              the KB's liboqs API roles

Outputs:
  src/cbom_binary_scanner/_internal/params/c_rules_liboqs.toml
  src/cbom_binary_scanner/_internal/params/liboqs_tables_generated.json

liboqs chooses algorithms by string (`OQS_KEM_new("ML-KEM-768")`), and the same string meant
different algorithms in different releases: `ML-KEM-768` is the FIPS 203 draft in 0.10.x and
FIPS 203 from 0.11; `FrodoKEM-640-AES` changed variant in 0.16. Each release's identifier
macros (`OQS_KEM_alg_ml_kem_768 "ML-KEM-768"`) are joined to its family yml's parameter set
and edition (`nist-round`, `spec-version`). A final-standard name that a release's header binds
to the draft implementation (0.10's `#define OQS_KEM_ml_kem_768_keypair
OQS_KEM_ml_kem_768_ipd_keypair`) takes the draft's parameter set.

Releases with the same soname form one *family* (0.12 / 0.13 are `liboqs.so.7`, 0.15 / 0.16
`liboqs.so.9`); each family's table keeps what its releases agree on, and `any` what every
release that has the string agrees on, for a binary whose soname is unknown (a static link, an
unversioned DLL).

Rules: the four factories read the name (`OQS_KEM_new`, `OQS_SIG_new`, `OQS_SIG_STFL_new`,
`OQS_SIG_STFL_SECRET_KEY_new`); every per-algorithm export (`OQS_KEM_ml_kem_768_encaps`,
`OQS_SIG_STFL_alg_xmss_sha256_h10_sign`, `OQS_SECRET_KEY_LMS_SHA256_H5_W1_new`) names its
algorithm in the symbol and gets a rule implying it. `OQS_*_alg_is_enabled` probes are not use
(decision 2) and get no rule.

    python scripts/generate_c_param_rules_liboqs.py           # write
    python scripts/generate_c_param_rules_liboqs.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base

ROOT = base.ROOT
PARAMS = base.PARAMS
RULES_OUT = PARAMS / "c_rules_liboqs.toml"
TABLES_OUT = PARAMS / "liboqs_tables_generated.json"
ANY = "any"
KINDS = ("kem", "sig", "sig_stfl")
_MACRO_PREFIX = {"kem": "OQS_KEM_alg_", "sig": "OQS_SIG_alg_", "sig_stfl": "OQS_SIG_STFL_alg_"}
FACTORIES = {
    "kem": ("OQS_KEM_new",),
    "sig": ("OQS_SIG_new",),
    "sig_stfl": ("OQS_SIG_STFL_new", "OQS_SIG_STFL_SECRET_KEY_new"),
}
# Export suffix -> operation, longest first so `_keypair_derand` is not read as `_keypair`.
_OPERATIONS = (
    ("_sign_with_ctx_str", "sign"),
    ("_verify_with_ctx_str", "verify"),
    ("_keypair_derand", "keygen"),
    ("_encaps_derand", "encapsulate"),
    ("_sigs_remaining", ""),
    ("_sigs_total", ""),
    ("_keypair", "keygen"),
    ("_encaps", "encapsulate"),
    ("_decaps", "decapsulate"),
    ("_sign", "sign"),
    ("_verify", "verify"),
    ("_new", ""),
)
_HASHES = {
    "SHA2_224": "SHA-224",
    "SHA2_256": "SHA-256",
    "SHA2_384": "SHA-384",
    "SHA2_512": "SHA-512",
    "SHA2_512_224": "SHA-512/224",
    "SHA2_512_256": "SHA-512/256",
    "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "SHAKE_128": "SHAKE128",
    "SHAKE_256": "SHAKE256",
}
_SLH = re.compile(r"SLH_DSA_(?:PURE|(?P<hash>\w+?)_PREHASH)_(?P<tree>SHA2|SHAKE)_(?P<set>\d+[SF])")

Entry = dict[str, str]


@dataclass
class Release:
    name: str
    soname: str
    entries: dict[str, Entry] = field(default_factory=dict)  # identifier -> fields
    exports: dict[str, tuple[str, str]] = field(default_factory=dict)  # symbol -> (id, operation)
    family_level: list[str] = field(default_factory=list)  # exports naming only a family
    kinds: set[str] = field(default_factory=set)  # kem / sig / sig_stfl: the generic headers


def _version(name: str) -> tuple[int, ...]:
    return tuple(int(x) for x in name.split("."))


def edition(family: str, nist_round: object, spec: object) -> str:
    """The standard or competition round the parameter set implements, from the yml."""
    text = str(nist_round)
    if text == "ipd":
        return {"ml_kem": "FIPS 203 draft", "ml_dsa": "FIPS 204 draft"}.get(family, "draft")
    if m := re.fullmatch(r"FIPS(\d+)", text):
        return f"FIPS {m.group(1)}"
    if text.isdigit():
        version = str(spec) if spec else ""
        # "NIST Round 3 submission" / "Round 2" restate the round: not a version.
        if version == "None" or re.fullmatch(r"(?i)(nist )?round \d+( submission)?", version):
            version = ""
        return f"NIST round {text}" + (f", {version}" if version else "")
    return ""


def entry(identifier: str, kind_family: str, nist_round: object, spec: object) -> Entry:
    """What an identifier names: the algorithm (as liboqs writes it, SLH-DSA spelled as FIPS
    205 does), the parameter set for stateful schemes, the edition, a prehash's hash."""
    name = identifier.removesuffix("-ipd")
    out: Entry = {}
    if m := _SLH.fullmatch(identifier):
        stem = f"SLH-DSA-{m.group('tree')}-{m.group('set')[:-1]}{m.group('set')[-1].lower()}"
        out["algorithm"] = ("Hash" + stem) if m.group("hash") else stem
        if m.group("hash"):
            out["hash_algorithm"] = _HASHES[m.group("hash")]
    elif kind_family == "lms":
        out["algorithm"], out["parameter_set"] = "LMS", identifier
    elif kind_family == "xmss":
        out["algorithm"] = "XMSS^MT" if identifier.startswith("XMSSMT") else "XMSS"
        out["parameter_set"] = identifier
    else:
        out["algorithm"] = name
    if ed := edition(kind_family, nist_round, spec):
        out["edition"] = ed
    return out


def _soname(directory: Path) -> str:
    text = (directory / "src" / "CMakeLists.txt").read_text(encoding="utf-8")
    m = re.search(r"SOVERSION\s+(\d+)", text)
    if m is None:
        raise ValueError(f"{directory.name}: no SOVERSION")
    return f"liboqs.so.{m.group(1)}"


def read_release(directory: Path) -> Release:
    release = Release(directory.name, _soname(directory))
    for kind in KINDS:
        generic = directory / "src" / kind / f"{kind}.h"
        if not generic.is_file():
            continue
        release.kinds.add(kind)
        macros = dict(
            re.findall(
                rf'#define ({_MACRO_PREFIX[kind]}\w+)\s+"([^"]+)"',
                generic.read_text(encoding="utf-8"),
            )
        )
        for header in sorted((directory / "src" / kind).glob(f"*/{kind}_*.h")):
            family = header.parent.name
            if header.name != f"{kind}_{family}.h":
                continue
            doc = yaml.safe_load(
                (directory / "docs" / "algorithms" / kind / f"{family}.yml").read_text("utf-8")
            )
            sets = {p["name"] for p in doc.get("parameter-sets", [])}
            text = header.read_text(encoding="utf-8")
            aliases = dict(re.findall(r"#define (OQS_\w+?)_keypair\s+(OQS_\w+?)_keypair\b", text))
            for symbol in re.findall(r"OQS_API\s+[\w\s\*]+?\b(OQS_\w+)\s*\(", text):
                _export(release, kind, symbol, macros)
            for macro, identifier in macros.items():
                suffix = macro[len(_MACRO_PREFIX[kind]) :]
                if not _belongs(text, kind, suffix):
                    continue
                parameter_set = identifier
                if identifier not in sets:
                    # A final name bound to the draft implementation by the header (0.10, 0.11).
                    target = aliases.get(_function_stem(kind, suffix))
                    draft = f"{identifier}-ipd"
                    if target is None or draft not in sets:
                        raise ValueError(f"{release.name}: {identifier} has no parameter set")
                    parameter_set = draft
                assert parameter_set in sets
                release.entries[identifier] = entry(
                    parameter_set, family, doc.get("nist-round"), doc.get("spec-version")
                )
    return release


def _function_stem(kind: str, suffix: str) -> str:
    return {"kem": "OQS_KEM_", "sig": "OQS_SIG_", "sig_stfl": "OQS_SIG_STFL_alg_"}[kind] + suffix


def _belongs(header_text: str, kind: str, suffix: str) -> bool:
    """Whether a family header declares the functions of the identifier macro `suffix`."""
    stem = _function_stem(kind, suffix)
    return re.search(rf"\b{re.escape(stem)}_(?:keypair|new)\b", header_text) is not None


def _export(release: Release, kind: str, symbol: str, macros: dict[str, str]) -> None:
    stem, operation = symbol, None
    for suffix, op in _OPERATIONS:
        if symbol.endswith(suffix):
            stem, operation = symbol[: -len(suffix)], op
            break
    if operation is None:
        release.family_level.append(symbol)
        return
    if stem.startswith("OQS_SECRET_KEY_"):
        macro = _MACRO_PREFIX["sig_stfl"] + stem[len("OQS_SECRET_KEY_") :].lower()
        operation = "keygen"
    elif kind == "sig_stfl":
        macro = stem
    else:
        macro = _MACRO_PREFIX[kind] + stem[len({"kem": "OQS_KEM_", "sig": "OQS_SIG_"}[kind]) :]
    identifier = macros.get(macro)
    if identifier is None:
        release.family_level.append(symbol)  # `OQS_SIG_STFL_alg_xmss_sign`: the family only
        return
    release.exports[symbol] = (identifier, operation)


def families(releases: list[Release]) -> dict[str, list[Release]]:
    out: dict[str, list[Release]] = {}
    for release in releases:
        out.setdefault(f"liboqs-so{release.soname.rsplit('.', 1)[1]}", []).append(release)
    return out


def _agreed(entries: Iterable[Entry]) -> Entry:
    """The fields every entry gives the same value (an absent field is a disagreement)."""
    listed = list(entries)
    if not listed:
        return {}
    keys = set.intersection(*(set(e) for e in listed))
    return {k: listed[0][k] for k in sorted(keys) if all(e[k] == listed[0][k] for e in listed)}


def tables(releases: list[Release], fams: dict[str, list[Release]]) -> dict[str, dict[str, Entry]]:
    identifiers = sorted({i for r in releases for i in r.entries})
    out: dict[str, dict[str, Entry]] = {ANY: {}}
    for identifier in identifiers:
        out[ANY][identifier] = _agreed(
            r.entries[identifier] for r in releases if identifier in r.entries
        )
    for family, members in fams.items():
        out[family] = {
            i: _agreed(r.entries[i] for r in members if i in r.entries)
            for i in identifiers
            if any(i in r.entries for r in members)
        }
    return out


def _decoders() -> tuple[tuple[str, str], ...]:
    return (
        ("algorithm", "liboqs_algorithm"),
        ("parameter_set", "liboqs_parameter_set"),
        ("edition", "liboqs_edition"),
        ("hash_algorithm", "liboqs_hash"),
    )


def build_rules(
    releases: list[Release], fams: dict[str, list[Release]], tabled: dict[str, dict[str, Entry]]
) -> list[dict[str, object]]:
    rules: list[dict[str, object]] = []
    # The factories: the identifier is the first argument.
    for kind, names in FACTORIES.items():
        present = [f for f, m in fams.items() if any(kind in r.kinds for r in m)]
        for name in names:
            scopes: list[tuple[str, tuple[str, ...]]] = [(ANY, ())]
            scopes += [
                (f, (f,)) for f in present if tabled[f] != _restricted(tabled[ANY], tabled[f])
            ]
            for family, abi in scopes:
                rule: dict[str, object] = {
                    "id": f"liboqs.{name}" + (f".{family}" if abi else ""),
                    "symbols": [name],
                    "param": [
                        {"arg": 1, "field": f, "decode": f"{d}:{family}"} for f, d in _decoders()
                    ],
                }
                if abi:
                    rule["library_abi"] = list(abi)
                rules.append(rule)
    # Per-algorithm exports: the symbol names the algorithm.
    groups: dict[tuple[str, str, tuple[str, ...], tuple[tuple[str, str], ...]], list[str]] = {}
    symbols = sorted({s for r in releases for s in r.exports})
    for symbol in symbols:
        holders = [r for r in releases if symbol in r.exports]
        identifier, operation = holders[0].exports[symbol]
        agreed = _agreed(r.entries[r.exports[symbol][0]] for r in holders)
        key = (identifier, operation, (), tuple(sorted(agreed.items())))
        groups.setdefault(key, []).append(symbol)
        for family, members in fams.items():
            mine = [r for r in members if symbol in r.exports]
            if not mine:
                continue
            own = _agreed(r.entries[r.exports[symbol][0]] for r in mine)
            if own != agreed:
                fkey = (identifier, operation, (family,), tuple(sorted(own.items())))
                groups.setdefault(fkey, []).append(symbol)
    seen: dict[str, int] = {}
    for (identifier, operation, abi, fields), syms in sorted(groups.items()):
        values = dict(fields)
        key = (
            "liboqs.alg."
            + re.sub(r"[^A-Za-z0-9]+", "_", identifier).strip("_").lower()
            + (f".{operation}" if operation else ".object")
            + (f".{abi[0]}" if abi else "")
        )
        seen[key] = seen.get(key, 0) + 1  # another set of releases with other fields
        rule: dict[str, object] = {
            "id": key if seen[key] == 1 else f"{key}.{seen[key]}",
            "symbols": syms,
        }
        if "algorithm" in values:
            rule["algorithm"] = values.pop("algorithm")
        if operation:
            rule["operation"] = operation
        if values:
            rule["implies"] = values
        if abi:
            rule["library_abi"] = list(abi)
        rules.append(rule)
    return rules


def _restricted(table: dict[str, Entry], like: dict[str, Entry]) -> dict[str, Entry]:
    return {k: table[k] for k in like if k in table}


def render_rules(rules: list[dict[str, object]]) -> str:
    lines = [
        "# GENERATED by scripts/generate_c_param_rules_liboqs.py from vendor/liboqs-api-headers",
        "# (dossier 0025). Do not edit: override in c_rules.toml.",
        "#",
        "# A decoder `name:family` reads that soname family's identifier table (`any`: what every",
        "# release with the identifier agrees on). A rule with `library_abi` applies to a binary",
        "# importing that family's soname and takes precedence over the unscoped rule.",
        "",
    ]
    for rule in rules:
        lines.append("[[rule]]")
        lines.append(f"id = {base._toml_value(rule['id'])}")
        lines.append('origin = "liboqs-headers"')
        for key in ("algorithm", "operation", "symbols", "implies", "library_abi", "note"):
            if key in rule:
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for p in rule.get("param", []):  # type: ignore[attr-defined]
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list | tuple):
        return [_jsonable(v) for v in value]
    return value


def build() -> tuple[str, str, list[str]]:
    root = base._latest("liboqs-api-headers")
    kb = base._latest("qs-knowledge-base")
    releases = [read_release(d) for d in root.iterdir() if d.is_dir()]
    releases.sort(key=lambda r: _version(r.name))
    fams = families(releases)
    tabled = tables(releases, fams)
    rules = build_rules(releases, fams, tabled)
    every, decisions = base.kb_apis(kb, "liboqs")
    report = [
        f"{r.name} ({r.soname}): {len(r.entries)} identifiers, {len(r.exports)} exports read, "
        f"{len(r.family_level)} family-level"
        for r in releases
    ]
    document = {
        "generated_by": "scripts/generate_c_param_rules_liboqs.py (dossier 0025)",
        "families": {f: [r.name for r in members] for f, members in fams.items()},
        "sonames": {members[0].soname: [f] for f, members in fams.items()},
        "tables": tabled,
        "liboqs_api": sorted(every),
        "liboqs_decisions": sorted(decisions),
    }
    tables_text = json.dumps(_jsonable(document), indent=1, ensure_ascii=False) + "\n"
    return render_rules(rules), tables_text, report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print what was read per release")
    args = parser.parse_args(argv)
    rules_text, tables_text, report = build()
    if args.report:
        for line in report:
            print("  " + line, file=sys.stderr)
    outputs = ((RULES_OUT, rules_text), (TABLES_OUT, tables_text))
    stale = [p for p, t in outputs if not p.is_file() or p.read_text(encoding="utf-8") != t]
    if args.check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs:
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {RULES_OUT.name} ({rules_text.count('[[rule]]')} rules), {TABLES_OUT.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
