#!/usr/bin/env python3
"""Generates `x1/network_policy_generated.py` from the vendored TLS and SSH policy sources.

Dossier: `docs/research/0009-server-config-surfaces.md`.

The package never reads `vendor/` (zero import-time I/O is a stated invariant), so every
fact the configuration parsers need from a vendored source is compiled into this module:

- **Mozilla server-side TLS guidelines** (`vendor/mozilla-server-side-tls`, MPL-2.0,
  vendored unmodified): the minimum Diffie-Hellman parameter size and the TLS versions each
  configuration level permits. The weak-DH threshold is Mozilla's `dh_param_size`, not a
  number chosen here, and a test asserts none of the versions this scanner calls weak is
  permitted at any Mozilla level.
- **ssh-audit's algorithm database** (`vendor/ssh-audit-kexdb`, MIT): for every SSH
  key-exchange, host-key, cipher and MAC name, the failures it records. Parsed as text; the
  file is never executed.
- **The IANA SSH registries** (`vendor/iana-ssh-parameters`): the set of registered names per
  category and the key-exchange registry's `OK to Implement` status. A name in the
  classification tables that neither registry nor ssh-audit knows is a typo, and the test
  suite fails on it.

    python scripts/generate_network_policy.py            # write
    python scripts/generate_network_policy.py --check    # CI staleness gate
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR = REPO_ROOT / "vendor"
OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "network_policy_generated.py"
)

_SECTIONS = ("kex", "key", "enc", "mac")
_IANA_FILES = {
    "kex": "kex-names.csv",
    "enc": "encryption-names.csv",
    "mac": "mac-names.csv",
    "key": "public-key-names.csv",
}


def _latest(source: str) -> Path:
    root = VENDOR / source
    dated = sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
    if not dated:
        raise SystemExit(f"no vendored snapshot under {root}; run scripts/vendor_fetch.py")
    return dated[-1]


def mozilla() -> tuple[str, int, dict[str, tuple[str, ...]]]:
    snapshot = _latest("mozilla-server-side-tls")
    data = json.loads((snapshot / "6.0.json").read_text(encoding="utf-8"))
    sizes = [
        int(c["dh_param_size"])
        for c in data["configurations"].values()
        if c.get("dh_param_size") is not None
    ]
    if not sizes:
        raise SystemExit("Mozilla guidelines state no dh_param_size")
    versions = {
        level: tuple(config["tls_versions"]) for level, config in data["configurations"].items()
    }
    return str(data["version"]), min(sizes), versions


def ssh_audit() -> tuple[dict[str, str], dict[str, dict[str, tuple[str, ...]]]]:
    """(failure constant -> its text, section -> name -> failure constants).

    Every name in the database is recorded, with an empty tuple when it has no failure, so
    "ssh-audit knows this name" and "ssh-audit fails this name" are separate facts."""
    text = (_latest("ssh-audit-kexdb") / "ssh2_kexdb.py.txt").read_text(encoding="utf-8")
    failure_text = dict(re.findall(r"^\s+(FAIL_[A-Z0-9_]+) = '([^']*)'\s*$", text, re.MULTILINE))
    start = text.index("MASTER_DB:")
    names: dict[str, dict[str, tuple[str, ...]]] = {}
    section = ""
    for line in text[start:].splitlines():
        header = re.match(r"^\s{8}'(kex|key|enc|mac)': \{\s*$", line)
        if header:
            section = header.group(1)
            names[section] = {}
            continue
        # Four lists (versions, failures, warnings, infos), though entries may stop early.
        entry = re.match(r"^\s{12}'([^']+)':\s*\[\[(.*?)\](?:,\s*\[(.*?)\])?", line)
        if entry and section:
            # ssh-audit occasionally files a WARN_* constant in the failure slot; only a
            # FAIL_* constant is a failure.
            fails = tuple(
                f.strip()
                for f in (entry.group(3) or "").split(",")
                if f.strip().startswith("FAIL_")
            )
            unknown = [f for f in fails if f not in failure_text]
            if unknown:
                raise SystemExit(f"ssh-audit entry {entry.group(1)!r} cites unknown {unknown}")
            names[section][entry.group(1)] = fails
    missing = [s for s in _SECTIONS if not names.get(s)]
    if missing:
        raise SystemExit(f"could not parse ssh-audit sections {missing}")
    return failure_text, names


def iana() -> tuple[dict[str, frozenset[str]], dict[str, str], dict[str, frozenset[str]]]:
    snapshot = _latest("iana-ssh-parameters")
    registered: dict[str, frozenset[str]] = {}
    status: dict[str, str] = {}
    historic: dict[str, frozenset[str]] = {}
    for section, filename in _IANA_FILES.items():
        rows = list(csv.DictReader(io.StringIO((snapshot / filename).read_text(encoding="utf-8"))))
        first = next(iter(rows[0]))
        registered[section] = frozenset(r[first].strip() for r in rows if r[first].strip())
        historic[section] = frozenset(
            r[first].strip() for r in rows if "HISTORIC" in r.get("Note", "")
        )
        if section == "kex":
            status = {r[first].strip(): r["OK to Implement"].strip() for r in rows}
    return registered, status, historic


def render() -> str:
    version, min_dh, versions = mozilla()
    failure_text, ssh = ssh_audit()
    registered, kex_status, historic = iana()
    lines = [
        '"""TLS and SSH policy facts from the vendored sources — GENERATED, do not edit.',
        "",
        "Regenerate with `scripts/generate_network_policy.py`; CI's `generated` job fails when",
        "the checked-in copy is stale. Dossier: `docs/research/0009-server-config-surfaces.md`.",
        "",
        "Sources: Mozilla server-side TLS guidelines (MPL-2.0, vendored unmodified), ssh-audit's",
        "algorithm database (MIT), the IANA SSH registries (public).",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f"MOZILLA_GUIDELINES_VERSION = {version!r}",
        "",
        "# The smallest dh_param_size any Mozilla configuration level states, in bits.",
        f"MOZILLA_MIN_DH_BITS: int = {min_dh}",
        "",
        "# TLS versions each Mozilla configuration level permits.",
        f"MOZILLA_TLS_VERSIONS: dict[str, tuple[str, ...]] = {versions!r}",
        "",
        "# ssh-audit's failure constants and their text.",
        "SSH_FAILURE_TEXT: dict[str, str] = {",
    ]
    for key in sorted(failure_text):
        text = failure_text[key]
        if len(text) <= 70:
            lines.append(f"    {key!r}: {text!r},")
        else:  # an implicit concatenation keeps every line under the lint limit
            pieces = [text[i : i + 64] for i in range(0, len(text), 64)]
            lines.append(f"    {key!r}: (")
            lines += [f"        {piece!r}" for piece in pieces]
            lines.append("    ),")
    lines += [
        "}",
        "",
        "# section -> algorithm name -> the failure constants ssh-audit records for it.",
        "# Sections: kex (key exchange), key (host/public-key algorithms), enc, mac.",
    ]
    lines.append("SSH_ALGORITHMS: dict[str, dict[str, tuple[str, ...]]] = {")
    for section in _SECTIONS:
        lines.append(f"    {section!r}: {{")
        for name in sorted(ssh[section]):
            lines.append(f"        {name!r}: {ssh[section][name]!r},")
        lines.append("    },")
    lines += ["}", "", "# The names each IANA SSH registry lists."]
    lines.append("IANA_SSH_NAMES: dict[str, frozenset[str]] = {")
    for section in _SECTIONS:
        lines.append(f"    {section!r}: frozenset({{")
        for name in sorted(registered[section]):
            lines.append(f"        {name!r},")
        lines.append("    }),")
    lines += [
        "}",
        "",
        "# Names an IANA registry annotates HISTORIC (arcfour*: RFC 8758; des-cbc: FIPS 46-3).",
    ]
    lines.append("IANA_SSH_HISTORIC: dict[str, frozenset[str]] = {")
    for section in _SECTIONS:
        lines.append(f"    {section!r}: frozenset({sorted(historic[section])!r}),")
    lines += ["}", "", "# The key-exchange registry's `OK to Implement` column (RFC 9142)."]
    lines.append("IANA_SSH_KEX_STATUS: dict[str, str] = {")
    for name in sorted(kex_status):
        lines.append(f"    {name!r}: {kex_status[name]!r},")
    lines += ["}", ""]
    return "\n".join(lines)


def ruff_format(source: str) -> str:
    import subprocess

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
    parser.add_argument("--check", action="store_true", help="fail if the file is stale")
    args = parser.parse_args(argv)
    rendered = ruff_format(render())
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date")
        return 0
    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
