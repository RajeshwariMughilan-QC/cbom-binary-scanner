"""Generate the s2n-tls call-site parameter rules and the security-policy table (dossier 0029).

Inputs (vendored, pinned):
  vendor/s2n-tls-policies/<date>/<tag>/      the policy sources at the last patch of each minor
                                             line: security policies, cipher / ECC / KEM
                                             preferences, cipher suites, curves, KEM groups
  vendor/s2n-tls-policies/<date>/aliases/    every tag's `{ .version = "<name>", .security_policy
                                             = &<policy> }` lines
  vendor/qs-knowledge-base/<date>/           the KB's s2n API roles

Outputs:
  src/cbom_binary_scanner/_internal/params/c_rules_s2n.toml
  src/cbom_binary_scanner/_internal/params/s2n_tables_generated.json

A program picks one policy by name (`s2n_config_set_cipher_preferences(config, "20240501")`);
the name stands for a minimum TLS version, cipher suites, curves and post-quantum groups. The
generator parses the C initialisers into those lists (entries under `#if` count: the program
configures them; whether the libcrypto offers them is a build matter), and keeps for each name
only what every vendored release agrees on: a dated policy is meant never to change (checked),
an alias ("default", "default_tls13") is repointed between releases and libs2n.so.1 never names
the release, so an alias whose targets differ keeps only its name.

    python scripts/generate_c_param_rules_s2n.py           # write
    python scripts/generate_c_param_rules_s2n.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base

ROOT = base.ROOT
PARAMS = base.PARAMS
RULES_OUT = PARAMS / "c_rules_s2n.toml"
TABLES_OUT = PARAMS / "s2n_tables_generated.json"
_FILES = (
    "tls/s2n_security_policies.c", "tls/s2n_cipher_preferences.c", "tls/s2n_ecc_preferences.c",
    "tls/s2n_kem_preferences.c", "tls/s2n_cipher_suites.c", "tls/s2n_kem.c",
    "crypto/s2n_ecc_evp.c",
)  # fmt: skip
_VERSIONS = {"S2N_SSLv3": "SSL 3.0", "S2N_TLS10": "TLS 1.0", "S2N_TLS11": "TLS 1.1",
             "S2N_TLS12": "TLS 1.2", "S2N_TLS13": "TLS 1.3"}  # fmt: skip
_ORDER = list(_VERSIONS.values())
# s2n's curve names -> the scanner's group names (decode.GROUP_ALIASES spells them so too).
_CURVES = {"x25519": "X25519", "x448": "X448", "secp256r1": "P-256", "secp384r1": "P-384",
           "secp521r1": "P-521"}  # fmt: skip
_TLS13_SUITE = re.compile(r"^TLS_(AES|CHACHA20)_")
Policy = dict[str, str]


def _clean(text: str) -> str:
    """Comments out, list macros (`#define S2N_TLS13_CIPHER_SUITES_20190801 &a, &b`) expanded,
    other preprocessor lines out: an entry under `#if` stays (see the docstring)."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    text = text.replace("\\\n", " ")
    defines: dict[str, str] = dict(
        re.findall(r"^[ \t]*#[ \t]*define[ \t]+(S2N_\w+)[ \t]+([^\n]*)", text, re.M)
    )
    text = re.sub(r"^[ \t]*#[^\n]*", " ", text, flags=re.M)
    for _ in range(3):  # a macro may name another
        text = re.sub(r"\b(S2N_\w+)\b", lambda m: defines.get(m.group(1), m.group(0)), text)
    return text


def arrays(text: str) -> dict[str, list[str]]:
    """`T *name[] = { &a, &b };` -> {name: [a, b]}. Every entry must be `&name`: anything else
    (a macro not expanded) stops the generator -- a list read in part would be a wrong value."""
    out = {}
    for m in re.finditer(r"\b(\w+)\s*\[\s*\w*\s*\]\s*=\s*\{([^{}]*)\}\s*;", text):
        entries = [e.strip() for e in m.group(2).split(",") if e.strip()]
        if not all(re.fullmatch(r"&\s*\w+", e) for e in entries):
            if any(e.startswith("&") for e in entries):  # a list of pointers with a stray entry
                raise ValueError(f"array {m.group(1)}: unreadable entries {entries}")
            continue  # not a pointer list (byte strings, numbers)
        out[m.group(1)] = [e.lstrip("&").strip() for e in entries]
    return out


def structs(text: str) -> dict[str, dict[str, str]]:
    """`struct T name = { .field = value, ... };` (one level of nesting) -> {name: fields}."""
    out: dict[str, dict[str, str]] = {}
    pattern = r"\bstruct\s+\w+\s+(\w+)\s*=\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*;"
    for m in re.finditer(pattern, text):
        fields: dict[str, str] = {}
        for f in re.finditer(r"\.(\w+)\s*=\s*(\{[^{}]*\}|[^,]+)", m.group(2)):
            fields[f.group(1)] = f.group(2).strip()
        # `#if ... = { real } #else = { 0 } #endif`: both branches survive _clean; keep the real.
        if fields or m.group(1) not in out:
            out.setdefault(m.group(1), fields)
            if fields and not out[m.group(1)]:
                out[m.group(1)] = fields
    return out


def read_release(directory: Path) -> dict[str, Policy]:
    """Policy struct name -> its contents, at one release."""
    text = "\n".join(_clean((directory / f).read_text(encoding="utf-8")) for f in _FILES)
    lists, objects = arrays(text), structs(text)

    def target(value: str) -> str:
        return value.lstrip("&").strip()

    def suite(name: str) -> str:
        iana = objects[name]["iana_value"]
        m = re.fullmatch(r"\{\s*(\w+)\s*\}", iana)
        if m is None:
            raise ValueError(f"{directory.name}: {name}: iana_value {iana!r}")
        return m.group(1)

    def curve(name: str) -> str:
        spelled = objects[name]["name"].strip('"')
        if spelled not in _CURVES:
            raise ValueError(f"{directory.name}: curve {spelled!r} not in the table")
        return _CURVES[spelled]

    def kem_group(name: str) -> str:
        return objects[name]["name"].strip('"')

    def members(struct: str, field: str) -> list[str]:
        value = objects[struct].get(field, "NULL")
        return [] if value in ("NULL", "0") else lists[target(value)]

    out: dict[str, Policy] = {}
    for name, fields in objects.items():
        if "minimum_protocol_version" not in fields or "cipher_preferences" not in fields:
            continue
        suites = [suite(s) for s in members(target(fields["cipher_preferences"]), "suites")]
        groups: list[str] = []
        kem = target(fields.get("kem_preferences", "NULL"))
        if kem in objects:
            groups += [kem_group(g) for g in members(kem, "tls13_kem_groups")]
        ecc = target(fields.get("ecc_preferences", "NULL"))
        if ecc in objects:
            groups += [curve(c) for c in members(ecc, "ecc_curves")]
        lowest = _VERSIONS[fields["minimum_protocol_version"]]
        highest = "TLS 1.3" if any(_TLS13_SUITE.match(s) for s in suites) else "TLS 1.2"
        span = _ORDER[_ORDER.index(lowest) : _ORDER.index(highest) + 1] or [lowest]
        policy = {"tls_versions": ", ".join(span), "cipher_suites": ":".join(suites)}
        if groups:
            policy["tls_groups"] = ":".join(dict.fromkeys(groups))
        out[name] = policy
    return out


def names(alias_file: Path) -> dict[str, str]:
    """Policy name -> struct, at one tag."""
    found = re.findall(
        r'\.version\s*=\s*"([^"]+)"\s*,\s*\.security_policy\s*=\s*&\s*(\w+)',
        alias_file.read_text(encoding="utf-8"),
    )
    return dict(found)


def _same(field: str, a: str, b: str) -> bool:
    """Equal, or -- for the suite and group lists -- the same members in another order (s2n
    reorders policies between releases; what is offered is unchanged)."""
    if field in ("cipher_suites", "tls_groups"):
        return sorted(a.split(":")) == sorted(b.split(":"))
    return a == b


def _agreed(readings: list[Policy]) -> Policy:
    """The fields every reading gives the same value; a list in the last reading's order."""
    keys = set.intersection(*(set(r) for r in readings)) if readings else set()
    return {
        k: readings[-1][k]
        for k in sorted(keys)
        if all(_same(k, r[k], readings[-1][k]) for r in readings)
    }


def build_tables(root: Path) -> tuple[dict[str, Policy], list[str]]:
    releases = {d.name: read_release(d) for d in sorted(root.iterdir()) if d.name.startswith("v")}
    # A struct's contents: what every full release that has it agrees on.
    contents: dict[str, Policy] = {}
    changed = []
    for struct in sorted({s for r in releases.values() for s in r}):
        readings = [r[struct] for r in releases.values() if struct in r]
        contents[struct] = _agreed(readings)
        if contents[struct] != readings[0]:
            changed.append(struct)
    # A name: what every tag's target agrees on; unknown targets (only in a tag that is not a
    # full release) count as a disagreement for every field.
    tags = sorted((root / "aliases").glob("v*.txt"))
    per_name: dict[str, list[Policy]] = {}
    for tag in tags:
        for name, struct in names(tag).items():
            per_name.setdefault(name, []).append(contents.get(struct, {}))
    table = {name: _agreed(readings) for name, readings in sorted(per_name.items())}
    return table, changed


# KB decision points that carry no cryptographic parameter, each with why (c_api.NO_PARAMETER).
NO_PARAMETER = {
    "s2n_connection_new": "a connection takes its settings from its configuration",
    "s2n_connection_set_config": "gives a connection a configuration; read where it was made",
    "s2n_config_disable_x509_verification": "peer-verification switch: not a crypto parameter",
    "s2n_config_disable_x509_time_verification": "peer-verification switch: not a crypto parameter",
    "s2n_config_set_check_stapled_ocsp_response": "peer-verification switch: no crypto parameter",
    "s2n_config_set_max_cert_chain_depth": "peer-verification setting: not a crypto parameter",
    "s2n_config_set_verify_host_callback": "peer-verification callback: not a crypto parameter",
    "s2n_connection_set_verify_host_callback": "peer-verification callback: not a crypto parameter",
    "s2n_config_set_verification_ca_location": "the trust store's location: data, not a parameter",
    "s2n_config_add_pem_to_trust_store": "a trust-store certificate: data, not a parameter",
    "s2n_config_load_system_certs": "loads the system trust store: no parameter",
    "s2n_config_wipe_trust_store": "empties the trust store: no parameter",
    "s2n_config_add_cert_chain_and_key": "the certificate and key are PEM data, not arguments",
    "s2n_config_add_cert_chain_and_key_to_store": "a certificate-and-key object: data",
    "s2n_config_set_cert_chain_and_key_defaults": "certificate-and-key objects: data",
    "s2n_cert_chain_and_key_load_pem": "the certificate and key are PEM data, not arguments",
    "s2n_cert_chain_and_key_load_pem_bytes": "the certificate and key are PEM data",
    "s2n_cert_chain_and_key_load_public_pem_bytes": "the certificate is PEM data",
    "s2n_config_add_dhparams": "the DH group is inside the PEM text passed: data",
    "s2n_config_add_ticket_crypto_key": "the ticket key bytes are data; the ticket cipher is s2n's",
    "s2n_config_set_session_tickets_onoff": "turns session tickets on or off: not a parameter",
    "s2n_config_require_ticket_forward_secrecy": "a session-ticket rule: not a crypto parameter",
    "s2n_config_set_client_auth_type": "whether the client must present a certificate",
    "s2n_connection_set_client_auth_type": "whether the client must present a certificate",
}

_DECODERS = (
    ("parameter_set", "s2n_policy_name"),
    ("tls_versions", "s2n_policy_versions"),
    ("cipher_suites", "s2n_policy_suites"),
    ("tls_groups", "s2n_policy_groups"),
)


def build_rules(table: dict[str, Policy]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for api in ("s2n_config_set_cipher_preferences", "s2n_connection_set_cipher_preferences"):
        rules.append({
            "id": f"s2n.{api}", "algorithm": "TLS", "operation": "config", "symbols": [api],
            "param": [{"arg": 2, "field": f, "decode": d} for f, d in _DECODERS],
        })  # fmt: skip
    default = {"parameter_set": "default", **table.get("default", {})}
    for api in ("s2n_config_new", "s2n_config_new_minimal"):
        rules.append({
            "id": f"s2n.{api}", "algorithm": "TLS", "operation": "config", "symbols": [api],
            "implies": default,
            "note": "the \"default\" policy unless the program sets another",
        })  # fmt: skip
    return rules


def render(rules: list[dict[str, Any]]) -> str:
    lines = [
        "# GENERATED by scripts/generate_c_param_rules_s2n.py from vendor/s2n-tls-policies",
        "# (dossier 0029). Do not edit: override in c_rules.toml.",
        "",
    ]
    for rule in rules:
        lines += ["[[rule]]", f"id = {base._toml_value(rule['id'])}", 'origin = "s2n-tls-sources"']
        for key in ("algorithm", "operation", "symbols", "implies", "note"):
            if key in rule:
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for p in rule.get("param", []):
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines)


def build() -> tuple[str, str, list[str]]:
    root = base._latest("s2n-tls-policies")
    kb = base._latest("qs-knowledge-base")
    table, changed = build_tables(root)
    every, decisions = base.kb_apis(kb, "s2n")
    unexplained = [
        d
        for d in decisions
        if d not in NO_PARAMETER
        and not d.startswith(
            ("s2n_config_set_cipher", "s2n_connection_set_cipher", "s2n_config_new")
        )
    ]
    if unexplained:
        raise ValueError(f"KB decision points with neither a rule nor a reason: {unexplained}")
    document = {
        "generated_by": "scripts/generate_c_param_rules_s2n.py (dossier 0029)",
        "policies": table,
        "s2n_api": sorted(every),
        "s2n_decisions": sorted(decisions),
        "no_parameter": NO_PARAMETER,
    }
    report = [
        f"{len(table)} policy names; {sum(1 for p in table.values() if 'cipher_suites' in p)} "
        f"with agreed suites; policy structs changed between releases: {changed or 'none'}",
        "aliases: " + ", ".join(f"{n}={'contents' if 'cipher_suites' in table[n] else 'name only'}"
                                for n in table if n.startswith("default")),
    ]  # fmt: skip
    text = json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    return render(build_rules(table)), text, report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print what was read")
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
