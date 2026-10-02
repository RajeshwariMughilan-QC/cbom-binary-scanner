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
import re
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


HEADERS_ROOT = REPO_ROOT / "vendor" / "openssl-ssl-headers"
_DEFINE = re.compile(
    r"^\s*#\s*define\s+((?:SSL3|TLS1_3|TLS1)_(CK|TXT|RFC))_(\w+)\s+(\"[^\"]*\"|\w+)\s*(?:/\*.*)?$"
)


def parse_openssl_headers() -> dict[str, tuple[str, int | None, str | None]]:
    """OpenSSL's own suite spellings from ssl3.h and tls1.h.

    Returns `{openssl_name: (iana_name_or_empty, code_point_or_None, defined_as)}`
    for every `*_TXT_*` define that resolves to a string. The header pairs each
    suite's three spellings: `*_CK_*` its code point, `*_TXT_*` OpenSSL's name,
    `*_RFC_*` the IANA name. An alias (`SSL3_CK_EDH_RSA_DES_192_CBC3_SHA`) is a
    define whose value is another define; it is followed, not guessed.
    """
    if not HEADERS_ROOT.is_dir():
        return {}
    dated = sorted(p for p in HEADERS_ROOT.iterdir() if p.is_dir())
    if not dated:
        return {}
    defines: dict[tuple[str, str, str], str] = {}
    for header in ("ssl3.h", "tls1.h"):
        for line in (dated[-1] / header).read_text(encoding="utf-8").splitlines():
            found = _DEFINE.match(line)
            if found:
                prefix, kind, rest, value = found.groups()
                defines[(prefix.rsplit("_", 1)[0], kind, rest)] = value

    def resolve(prefix: str, kind: str, name: str, depth: int = 0) -> str | None:
        value = defines.get((prefix, kind, name))
        if value is None or depth > 4:
            return None
        if value.startswith('"') or value.lower().startswith("0x"):
            return value
        # Another define: `SSL3_CK_DHE_RSA_...` -> same prefix, same kind.
        alias = re.match(r"^(?:SSL3|TLS1_3|TLS1)_(?:CK|TXT|RFC)_(\w+)$", value)
        return resolve(prefix, kind, alias.group(1), depth + 1) if alias else None

    out: dict[str, tuple[str, int | None, str | None]] = {}
    for (prefix, kind, name), _value in sorted(defines.items()):
        if kind != "TXT":
            continue
        text = resolve(prefix, "TXT", name)
        if text is None or not text.startswith('"'):
            continue
        rfc = resolve(prefix, "RFC", name)
        ck = resolve(prefix, "CK", name)
        code = int(ck, 16) & 0xFFFF if ck and ck.lower().startswith("0x") else None
        out[text.strip('"')] = (rfc.strip('"') if rfc else "", code, name)
    return out


def apply_openssl_headers(rows: list[dict[str, object]]) -> tuple[int, int, list[str]]:
    """Fill `openssl_name` and collect aliases from OpenSSL's headers.

    Two independent facts name the suite a header entry belongs to: the IANA
    name (`*_RFC_*`) and the code point (`*_CK_*`). They must agree; a
    disagreement is reported and the entry skipped, never resolved by choosing
    one. Returns (names filled in, aliases added, disagreements).
    """
    spellings = parse_openssl_headers()
    by_iana = {str(r["name"]): r for r in rows}
    by_code = {str(r["code_point"]).lower(): r for r in rows}
    filled = added = 0
    problems: list[str] = []
    for openssl_name, (iana, code, _define) in spellings.items():
        by_name_row = by_iana.get(iana) if iana else None
        by_code_row = (
            by_code.get(f"{code >> 8:#04x},{code & 0xFF:#04x}") if code is not None else None
        )
        if by_name_row is not None and by_code_row is not None and by_name_row is not by_code_row:
            problems.append(
                f"{openssl_name}: header RFC name says {by_name_row['name']}, code point says "
                f"{by_code_row['name']}"
            )
            continue
        row = by_name_row or by_code_row
        if row is None:
            continue
        aliases = row.setdefault("openssl_aliases", [])
        assert isinstance(aliases, list)
        if not row["openssl_name"]:
            row["openssl_name"] = openssl_name
            filled += 1
        elif openssl_name != row["openssl_name"] and openssl_name not in aliases:
            aliases.append(openssl_name)
            added += 1
    for row in rows:
        row["openssl_aliases"] = tuple(sorted(row.get("openssl_aliases", [])))  # type: ignore[call-overload]
    return filled, added, problems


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
        "GnuTLS's own spellings of it. OpenSSL names the table leaves blank, and OpenSSL's",
        "aliases (`EDH-RSA-DES-CBC3-SHA`), come from vendor/openssl-ssl-headers, each",
        "cross-checked by IANA name against code point.",
        "",
        "A TLS 1.3 suite has no separate key-exchange or",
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
            f"        openssl_aliases={row['openssl_aliases']!r},",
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
        keys = (row["name"], row["openssl_name"], row["gnutls_name"], *row["openssl_aliases"])  # type: ignore[misc]
        for key in keys:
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
    filled, aliased, header_problems = apply_openssl_headers(rows)
    if header_problems:
        for line in header_problems:
            print(f"  DISAGREEMENT {line}")
        raise SystemExit(
            f"{len(header_problems)} OpenSSL header entr(ies) disagree with themselves"
        )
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
        f"{decomposed} fully decomposed, {agreed} cross-checked against IANA; OpenSSL headers "
        f"filled {filled} names and {aliased} aliases"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
