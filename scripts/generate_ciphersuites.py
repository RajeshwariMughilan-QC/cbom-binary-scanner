"""Generates `x1/ciphersuites_generated.py` from the vendored sonar-cryptography
cipher-suite table.

Phase D of `docs/plans/x1-knowledge-base-expansion.md`, scoped by
`docs/plans/phase-c-d-research-dossier.md`.

**What this adds that we did not have.** The vendored IANA registry gives 356
suites as names and code points — enough to say "this suite is registered",
nothing more. Every place a suite is actually recovered (M4 reading `ciphers`
out of an `openssl.cnf`, a `java.security` entry or a Spring config; M6 reading
`SSL_CIPHER_get_name` off a live handshake) therefore ends at the suite name.
This table decomposes the name into the four algorithms it denotes, so one
observed suite becomes four algorithm findings.

It also carries OpenSSL's and GnuTLS's own spellings, which matters more than
it sounds: an `openssl.cnf` says `ECDHE-RSA-AES128-GCM-SHA256`, not
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, and nothing here could previously
bridge the two.

**Two-source agreement.** Every suite that also appears in the IANA snapshot
must agree with it on the code point, and the count of agreements is printed
and pinned by test. The two sources are independent — IANA registers the code
point, sonar-cryptography's table is assembled from implementation
documentation — so a disagreement is a real signal rather than a formatting
difference.

    python scripts/generate_ciphersuites.py            # regenerate
    python scripts/generate_ciphersuites.py --check    # fail if stale
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.x1.identity_generated import (  # noqa: E402
    TLS_CIPHER_SUITES,
)

VENDOR_ROOT = REPO_ROOT / "vendor" / "sonar-cryptography"
OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "ciphersuites_generated.py"
)

# The table writes "-" where a field does not apply: TLS 1.3 suites negotiate
# key exchange and authentication separately from the suite, so those two are
# genuinely absent rather than unknown. `None` carries that distinction into
# the schema instead of a string nothing downstream would know to special-case.
_NOT_APPLICABLE = {"", "-"}


def latest_snapshot() -> Path:
    if not VENDOR_ROOT.is_dir():
        msg = f"no vendored snapshot under {VENDOR_ROOT}; run scripts/vendor_fetch.py"
        raise SystemExit(msg)
    dated = sorted(p for p in VENDOR_ROOT.iterdir() if p.is_dir())
    if not dated:
        raise SystemExit(f"no dated snapshot under {VENDOR_ROOT}")
    return dated[-1]


def _clean(value: object) -> str | None:
    text = str(value).strip()
    return None if text in _NOT_APPLICABLE else text


def parse(payload: str) -> list[dict[str, object]]:
    suites = json.loads(payload)["ciphersuites"]
    rows: list[dict[str, object]] = []
    for entry in suites:
        for name, body in entry.items():
            high, low = body["hex_byte_1"], body["hex_byte_2"]
            rows.append(
                {
                    "name": name,
                    # Rendered the way IANA prints a code point, so the two
                    # sources can be compared without either being reformatted
                    # at comparison time.
                    "code_point": f"{int(str(high), 16):#04x},{int(str(low), 16):#04x}",
                    "openssl_name": _clean(body.get("openssl_name")),
                    "gnutls_name": _clean(body.get("gnutls_name")),
                    "key_exchange": _clean(body.get("kex_algorithm")),
                    "authentication": _clean(body.get("auth_algorithm")),
                    "encryption": _clean(body.get("enc_algorithm")),
                    "hash": _clean(body.get("hash_algorithm")),
                    "security": _clean(body.get("security")),
                    "tls_versions": tuple(str(v) for v in body.get("tls_version", ())),
                }
            )
    rows.sort(key=lambda r: str(r["name"]))
    return rows


def cross_check(rows: list[dict[str, object]]) -> tuple[int, list[str]]:
    """Agreement with the IANA snapshot on the code point."""
    iana = {suite.name: suite.value.replace(" ", "") for suite in TLS_CIPHER_SUITES}
    agreed, disagreements = 0, []
    for row in rows:
        registered = iana.get(str(row["name"]))
        if registered is None:
            continue
        if registered.lower() == str(row["code_point"]).lower():
            agreed += 1
        else:
            disagreements.append(f"{row['name']}: IANA {registered} vs table {row['code_point']}")
    return agreed, disagreements


def render(rows: list[dict[str, object]], snapshot: Path, agreed: int) -> str:
    label = f"vendor/sonar-cryptography/{snapshot.name}"
    lines = [
        '"""TLS cipher-suite decomposition — GENERATED, do not edit by hand.',
        "",
        f"Source: {label}/ciphersuites.json",
        "(PQCA/sonar-cryptography, Apache-2.0), regenerated by",
        "`scripts/generate_ciphersuites.py`.",
        "",
        "Each suite carries the four algorithms its name denotes, plus OpenSSL's and",
        "GnuTLS's own spellings of it. A TLS 1.3 suite has no separate key-exchange or",
        "authentication algorithm — those are negotiated independently of the suite —",
        "so those fields are `None` rather than a placeholder string.",
        "",
        f"{agreed} of these suites also appear in the vendored IANA registry, and every",
        "one of them agrees with it on the code point.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from cbom_binary_scanner._internal.x1.schema import CipherSuite",
        "",
        "ALL_CIPHER_SUITES: tuple[CipherSuite, ...] = (",
    ]
    for row in rows:
        lines += [
            "    CipherSuite(",
            f"        name={row['name']!r},",
            f"        code_point={row['code_point']!r},",
            f"        openssl_name={row['openssl_name']!r},",
            f"        gnutls_name={row['gnutls_name']!r},",
            f"        key_exchange={row['key_exchange']!r},",
            f"        authentication={row['authentication']!r},",
            f"        encryption={row['encryption']!r},",
            f"        hash={row['hash']!r},",
            f"        security={row['security']!r},",
            f"        tls_versions={row['tls_versions']!r},",
            "    ),",
        ]
    lines += [
        ")",
        "",
        "# Every spelling a suite is known by -> the suite. Built here rather than at",
        "# import time so the collision behaviour is visible in the diff: an OpenSSL or",
        "# GnuTLS name that two suites claim is omitted rather than resolved to one.",
        "SUITES_BY_NAME: dict[str, CipherSuite] = {",
    ]
    claims: dict[str, list[str]] = {}
    for row in rows:
        for key in (row["name"], row["openssl_name"], row["gnutls_name"]):
            if key:
                claims.setdefault(str(key), []).append(str(row["name"]))
    by_name = {row["name"]: row for row in rows}
    for key, owners in sorted(claims.items()):
        if len(set(owners)) != 1:
            continue
        index = rows.index(by_name[owners[0]])
        lines.append(f"    {key!r}: ALL_CIPHER_SUITES[{index}],")
    lines += ["}", ""]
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

    snapshot = latest_snapshot()
    rows = parse((snapshot / "ciphersuites.json").read_text(encoding="utf-8"))
    agreed, disagreements = cross_check(rows)
    if disagreements:
        # Loud rather than lenient, the same rule the OID parser follows: a
        # code-point disagreement between two independent sources is the one
        # thing this cross-check exists to surface.
        for line in disagreements:
            print(f"  DISAGREEMENT {line}")
        raise SystemExit(f"{len(disagreements)} suite(s) disagree with the IANA registry")

    rendered = ruff_format(render(rows, snapshot, agreed))
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != rendered:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale — rerun without --check")
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} is up to date ({len(rows)} suites)")
        return 0

    OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    decomposed = sum(1 for r in rows if r["encryption"] and r["hash"])
    print(
        f"wrote {OUTPUT.relative_to(REPO_ROOT)}: {len(rows)} suites, "
        f"{decomposed} fully decomposed, {agreed} cross-checked against IANA"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
