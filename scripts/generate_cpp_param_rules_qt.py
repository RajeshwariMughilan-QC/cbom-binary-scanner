"""Generate the Qt 6 call-site parameter rules and enum tables (dossier 0031).

Qt is LGPL-3.0 / GPL: **no Qt header enters the tree** (decision 1). This generator reads the
headers from Ubuntu 24.04's `qt6-base-dev` (6.4.2+dfsg-21.1build5, sha256 below) unpacked
outside the repository -- `$QT6_INCLUDE`, default `../external/qt6-include` -- and the repository
keeps only what it derives: enum numbers (facts about the ABI) and which parameter carries them.
The KB's Qt decision points are read from the KB repository at the pinned commit, not vendored.

Outputs: params/cpp_rules_qt.toml, params/qt_tables_generated.json.

    python scripts/generate_cpp_param_rules_qt.py           # write (needs the headers)
    python scripts/generate_cpp_param_rules_qt.py --check   # exit 1 if stale; 0 with a note
                                                             # when the headers are not present
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_c_param_rules as base
from generate_cpp_param_rules_botan import declarations

ROOT = base.ROOT
PARAMS = base.PARAMS
RULES_OUT = PARAMS / "cpp_rules_qt.toml"
TABLES_OUT = PARAMS / "qt_tables_generated.json"
SOURCE = {
    "package": "qt6-base-dev 6.4.2+dfsg-21.1build5 (Ubuntu 24.04, amd64)",
    "sha256": "f81ea0070597621c2a1027d753c343c8204a2fce601b1a92d6e264d909a32bfb",
}
# Outside the repository (a sibling folder), copied from the unpacked package (dossier 0031);
# never committed.
DEFAULT_INCLUDE = str(ROOT.parent / "external" / "qt6-include")
_KB = os.environ.get("QS_KB_REPO", "E:/QuantShield-Code-Scanner")
_KB_COMMIT = "cd86e31c9edf63af440a522db5497bb0a5df9b8b"

_HASH_NAMES = {
    "Md4": "MD4",
    "Md5": "MD5",
    "Sha1": "SHA-1",
    "Sha224": "SHA-224",
    "Sha256": "SHA-256",
    "Sha384": "SHA-384",
    "Sha512": "SHA-512",
    "Keccak_224": "Keccak-224",
    "Keccak_256": "Keccak-256",
    "Keccak_384": "Keccak-384",
    "Keccak_512": "Keccak-512",
    "RealSha3_224": "SHA3-224",
    "RealSha3_256": "SHA3-256",
    "RealSha3_384": "SHA3-384",
    "RealSha3_512": "SHA3-512",
    "Blake2b_160": "BLAKE2b-160",
    "Blake2b_256": "BLAKE2b-256",
    "Blake2b_384": "BLAKE2b-384",
    "Blake2b_512": "BLAKE2b-512",
    "Blake2s_128": "BLAKE2s-128",
    "Blake2s_160": "BLAKE2s-160",
    "Blake2s_224": "BLAKE2s-224",
    "Blake2s_256": "BLAKE2s-256",
}
_PROTOCOLS = {
    "TlsV1_0": "TLS 1.0",
    "TlsV1_1": "TLS 1.1",
    "TlsV1_2": "TLS 1.2",
    "TlsV1_3": "TLS 1.3",
    "AnyProtocol": "library default",
    "SecureProtocols": "library default",
    "TlsV1_0OrLater": "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3",
    "TlsV1_1OrLater": "TLS 1.1, TLS 1.2, TLS 1.3",
    "TlsV1_2OrLater": "TLS 1.2, TLS 1.3",
    "TlsV1_3OrLater": "TLS 1.3",
    "DtlsV1_0": "DTLS 1.0",
    "DtlsV1_2": "DTLS 1.2",
    "DtlsV1_0OrLater": "DTLS 1.0, DTLS 1.2",
    "DtlsV1_2OrLater": "DTLS 1.2",
}
_KEY_ALGORITHMS = {"Rsa": "RSA", "Dsa": "DSA", "Ec": "EC", "Dh": "DH"}


def enum(text: str, name: str) -> dict[str, int]:
    """`enum <name> { A, B = 5, C, D = B }` -> {A: 0, B: 5, C: 6}; aliases (`= Other`) are left
    out (the number belongs to the name it copies). Entries under `#if` count: every branch."""
    m = re.search(rf"\benum\s+{name}\s*\{{(.*?)\}};", text, re.S)
    if m is None:
        raise ValueError(f"no enum {name}")
    body = re.sub(r"/\*.*?\*/|//[^\n]*|^\s*#[^\n]*", "", m.group(1), flags=re.S | re.M)
    body = re.sub(r"QT_DEPRECATED_VERSION_X_\d+_\d+\([^)]*\)", "", body)
    out, last = {}, -1
    for entry in (e.strip() for e in body.split(",") if e.strip()):
        key, _, value = (s.strip() for s in entry.partition("="))
        if value and not re.fullmatch(r"-?\d+", value):
            continue  # an alias
        last = int(value) if value else last + 1
        out[key] = last
    return out


def _named(numbers: dict[str, int], names: dict[str, str]) -> dict[str, str]:
    return {
        str(n): names[k] for k, n in sorted(numbers.items(), key=lambda kv: kv[1]) if k in names
    }


# (KB name, qualified name, arity, [(arg, field, decode, unit)], algorithm, operation)
RULES: list[tuple[str, str, int, list[tuple[int, str, str, str]], str, str]] = [
    (
        "QCryptographicHash",
        "QCryptographicHash::QCryptographicHash",
        1,
        [(1, "algorithm", "qt_hash", "")],
        "",
        "digest",
    ),
    ("", "QCryptographicHash::hash", 2, [(2, "algorithm", "qt_hash", "")], "", "digest"),
    (
        "QMessageAuthenticationCode",
        "QMessageAuthenticationCode::QMessageAuthenticationCode",
        2,
        [(1, "hash_algorithm", "qt_hash", "")],
        "HMAC",
        "mac",
    ),
    (
        "",
        "QMessageAuthenticationCode::hash",
        3,
        [(3, "hash_algorithm", "qt_hash", "")],
        "HMAC",
        "mac",
    ),
    (
        "QPasswordDigestor.deriveKeyPbkdf2",
        "QPasswordDigestor::deriveKeyPbkdf2",
        5,
        [
            (1, "hash_algorithm", "qt_hash", ""),
            (4, "iterations", "int", ""),
            (5, "output_size", "c_size", "bytes"),
        ],
        "PBKDF2",
        "derive",
    ),
    (
        "QPasswordDigestor.deriveKeyPbkdf1",
        "QPasswordDigestor::deriveKeyPbkdf1",
        5,
        [
            (1, "hash_algorithm", "qt_hash", ""),
            (4, "iterations", "int", ""),
            (5, "output_size", "c_size", "bytes"),
        ],
        "PBKDF1",
        "derive",
    ),
    ("QSslKey", "QSslKey::QSslKey", 5, [(2, "algorithm", "qt_key_algorithm", "")], "", ""),
] + [
    (
        f"{cls}.setProtocol",
        f"{cls}::setProtocol",
        1,
        [(1, "tls_versions", "qt_ssl_protocol", "")],
        "TLS",
        "config",
    )
    for cls in ("QSslConfiguration", "QSslSocket", "QDtls", "QSslServer")
]
_HEADERS = (
    "QtCore/qcryptographichash.h",
    "QtCore/qmessageauthenticationcode.h",
    "QtNetwork/qpassworddigestor.h",
    "QtNetwork/qssl.h",
    "QtNetwork/qsslconfiguration.h",
    "QtNetwork/qsslsocket.h",
    "QtNetwork/qsslkey.h",
    "QtNetwork/qdtls.h",
    "QtNetwork/qsslserver.h",
)
_EXPLAINED = "objects or switches: no crypto parameter readable at the call (dossier 0031)"
NO_PARAMETER = {
    "setPeerVerifyMode": "peer-verification mode: not a cryptographic parameter",
    "setCiphers": "a QList<QSslCipher> or a QString built at run time: objects, not read",
    "setSslConfiguration": "applies a configuration; read where it was set",
    "setEllipticCurves": "a QList<QSslEllipticCurve>: objects, not read",
    "setDiffieHellmanParameters": "DH parameters as data",
    "setPrivateKey": "a key object: read where it was made (QSslKey)",
    "setSslOption": "a TLS feature switch: not a cryptographic parameter",
    "defaultConfiguration": "returns a configuration: no parameter",
    "setDefaultConfiguration": "applies a configuration; read where it was set",
    "defaultDtlsConfiguration": "returns a configuration: no parameter",
    "connectToHostEncrypted": "starts a handshake: the settings are the configuration's",
    "startClientEncryption": "starts a handshake: the settings are the configuration's",
    "startServerEncryption": "starts a handshake: the settings are the configuration's",
    "ignoreSslErrors": "error handling: not a cryptographic parameter",
    "ignoreVerificationErrors": "error handling: not a cryptographic parameter",
    "QSslCipher": "a suite named by a QString: a heap object, not read",
    "fromShortName": "a curve named by a QString: a heap object, not read",
    "fromLongName": "a curve named by a QString: a heap object, not read",
    "QDtls": "a DTLS connection object: its settings are set by later calls",
}


def _kb_decisions() -> list[str]:
    path = "joern-scanner/knowledge_base/Cpp/crypto_api_spec/qt_crypto_api_spec.csv"
    text = subprocess.run(  # noqa: S603 -- fixed argv, generation-time developer tool
        ["git", "-C", _KB, "show", f"{_KB_COMMIT}:{path}"],  # noqa: S607
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")
    rows = csv.DictReader(io.StringIO(text))
    return sorted({r["function_name"] for r in rows if r["role"] == "decision_point"})


def build(include: Path) -> tuple[str, str, list[str]]:
    texts = {
        h: (include / h).read_text(encoding="utf-8") for h in _HEADERS if (include / h).is_file()
    }
    every = "\n".join(texts.values())
    tables = {
        "hash": _named(enum(texts["QtCore/qcryptographichash.h"], "Algorithm"), _HASH_NAMES),
        "ssl_protocol": _named(enum(texts["QtNetwork/qssl.h"], "SslProtocol"), _PROTOCOLS),
        "key_algorithm": _named(enum(texts["QtNetwork/qssl.h"], "KeyAlgorithm"), _KEY_ALGORITHMS),
    }
    rules, kb_names, report = [], {}, []
    for kb, qname, arity, params, algorithm, operation in RULES:
        cls, func = qname.rsplit("::", 1)
        found = [d for d in declarations(every, cls, func) if len(d) == arity]
        if not found:
            report.append(f"{qname}/{arity}: not declared in Qt 6.4 -- no rule")
            continue
        report.append(f"{qname}/{arity}: {found[0]}")
        if kb:
            kb_names[kb] = qname
        rule: dict[str, Any] = {
            "id": f"qt.{qname.replace('::', '.')}.{arity}",
            "symbols": [qname],
            "arity": arity,
        }
        if algorithm:
            rule["algorithm"] = algorithm
        if operation:
            rule["operation"] = operation
        rule["param"] = [
            {"arg": a, "field": f, "decode": d} | ({"unit": u} if u else {})
            for a, f, d, u in params
        ]
        rules.append(rule)
    decisions = _kb_decisions()
    explained = {}
    for d in decisions:
        if d in kb_names:
            continue
        reason = NO_PARAMETER.get(d.rsplit(".", 1)[-1])
        if reason is None:
            reason = "not declared in Qt 6.4 (no call to read)"
        explained[d.replace(".", "::")] = reason
    document = {
        "generated_by": "scripts/generate_cpp_param_rules_qt.py (dossier 0031)",
        "source": SOURCE,
        "tables": tables,
        "kb_names": kb_names,
        "qt_decisions": sorted(kb_names.values()),
        "qt_api": sorted(kb_names.values()),
        "no_parameter": explained,
    }
    lines = [
        "# GENERATED by scripts/generate_cpp_param_rules_qt.py from Qt 6.4.2's headers (not",
        "# vendored: LGPL / GPL; dossier 0031). Only enum numbers and positions are kept.",
        "",
    ]
    for rule in rules:
        lines += ["[[rule]]", f"id = {base._toml_value(rule['id'])}", 'origin = "qt-headers"']
        for key in ("algorithm", "operation", "symbols", "arity"):
            if key in rule:
                lines.append(f"{key} = {base._toml_value(rule[key])}")
        for p in rule["param"]:
            lines.append("[[rule.param]]")
            lines.extend(f"{k} = {base._toml_value(v)}" for k, v in p.items())
        lines.append("")
    return "\n".join(lines), json.dumps(document, indent=1, sort_keys=True) + "\n", report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    parser.add_argument("--report", action="store_true", help="print the declarations used")
    args = parser.parse_args(argv)
    include = Path(os.environ.get("QT6_INCLUDE", DEFAULT_INCLUDE))
    try:
        present = (include / "QtCore" / "qcryptographichash.h").is_file()
    except OSError:
        present = False
    if not present:
        print(f"Qt headers not found at {include}: outputs not regenerated", file=sys.stderr)
        return 0 if args.check else 2
    rules_text, tables_text, report = build(include)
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
