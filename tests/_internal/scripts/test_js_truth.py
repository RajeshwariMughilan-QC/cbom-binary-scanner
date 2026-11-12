"""JavaScript call sites against execution truth (dossier 0034).

`tests/fixtures/scripts/node/app/` ran under `truth_hook.js` (Node 20.19): `truth.json` holds the
arguments every watched crypto call really received, with its line. The scanner's facts for
those calls must agree with every value they claim (0 wrong); the rules then report the
values in `EXPECTED`. The same files inside an asar and a Node single-executable blob report
the same.
"""

from __future__ import annotations

import json
import logging
import struct
import tempfile
from pathlib import Path
from typing import Any, cast

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.ingest.script_bundles import (
    SEA_FUSE_SET,
    read_asar,
    read_node_sea,
)
from cbom_binary_scanner._internal.scripts.js_facts import js_facts

HERE = Path(__file__).resolve().parents[2] / "fixtures" / "scripts" / "node"
APP = HERE / "app"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))


def _facts() -> dict[tuple[str, int, str], dict[str, Any]]:
    out: dict[tuple[str, int, str], dict[str, Any]] = {}
    for path in sorted(APP.glob("*.js")):
        for fact in js_facts(path.read_bytes(), path.name).facts:
            callee = str(fact["callee"]).replace("crypto.webcrypto.subtle.", "crypto.subtle.")
            out[(path.name, int(cast(int, fact["line"])), callee)] = fact
    return out


def _known(values: list[dict[str, Any]]) -> list[object]:
    return [next(iter(v.values())) for v in values if set(v) & {"str", "int", "bool"}]


def test_every_value_the_facts_claim_is_the_one_node_received() -> None:
    facts = _facts()
    checked = wrong = missing = 0
    for call in TRUTH:
        api = call["api"].replace("crypto.webcrypto.subtle.", "crypto.subtle.")
        fact = facts.get((call["file"], call["line"], api))
        if fact is None:
            missing += 1
            continue
        for i, real in enumerate(call["args"], start=1):
            if isinstance(real, dict):
                for key, value in _flatten(real).items():
                    claimed = _known(fact["kwargs"].get(f"{i}.{key}", []))
                    checked += bool(claimed)
                    wrong += bool(claimed) and claimed != [value]
            elif real is not None and i <= len(fact["args"]):
                claimed = _known(fact["args"][i - 1])
                checked += bool(claimed)
                wrong += bool(claimed) and claimed != [real]
    assert (missing, wrong) == (0, 0)
    assert checked >= 40  # the truth's literal / constant arguments, all read


def _flatten(obj: dict[str, Any], prefix: str = "") -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in obj.items():
        if isinstance(value, dict):
            out.update(_flatten(value, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = value
    return out


_OAEP_SHA256 = {"padding": ["OAEP"], "hash_algorithm": ["SHA-256"]}
EXPECTED = {
    ("keys", "crypto.generateKeyPairSync", 15): ("RSA", {"key_size": [3072]}),
    ("keys", "crypto.generateKeyPairSync", 16): ("EC", {"curve": ["P-256"]}),
    ("keys", "crypto.generateKeyPairSync", 17): (
        "RSA-PSS", {"key_size": [2048], "hash_algorithm": ["SHA-384"], "salt_size": [32]},
    ),
    ("keys", "crypto.generateKeyPairSync", 18): ("Ed25519", {}),
    ("keys", "crypto.generateKeySync", 19): ("HMAC", {"key_size": [512]}),
    ("symmetric", "crypto.createCipheriv", 25): ("AES-256-GCM", {"tag_size": [12]}),
    ("symmetric", "crypto.createCipheriv", 27): ("CHACHA20-POLY1305", {"tag_size": [16]}),
    ("symmetric", "crypto.createHash", 28): ("SHA3-256", {}),
    ("symmetric", "crypto.createHmac", 29): ("HMAC", {"hash_algorithm": ["SHA-512"]}),
    ("kdf", "crypto.pbkdf2Sync", 33): (
        "PBKDF2", {"iterations": [600000], "output_size": [32], "hash_algorithm": ["SHA-256"]},
    ),
    ("kdf", "crypto.scryptSync", 34): (
        "scrypt", {"output_size": [64], "iterations": [16384], "parallelism": [2]},
    ),
    ("kdf", "crypto.hkdfSync", 35): ("HKDF", {"hash_algorithm": ["SHA-384"], "output_size": [48]}),
    ("rsa", "crypto.generateKeyPairSync", 39): ("RSA", {"key_size": [2048]}),
    ("rsa", "crypto.publicEncrypt", 40): ("RSA", _OAEP_SHA256),
    ("rsa", "crypto.privateDecrypt", 44): ("RSA", _OAEP_SHA256),
    ("rsa", "crypto.createSign", 48): ("", {"hash_algorithm": ["SHA-256"]}),
    ("rsa", "crypto.createECDH", 49): ("ECDH", {"curve": ["P-384"]}),
    ("context", "tls.createSecureContext", 65): (
        "TLS", {"tls_versions": ["TLS 1.3"], "cipher_suites": ["TLS_AES_256_GCM_SHA384"]},
    ),
    # WebCrypto through a local alias (`const subtle = crypto.webcrypto.subtle`)
    ("web", "crypto.webcrypto.subtle.generateKey", 54): ("AES-GCM", {"key_size": [128]}),
    ("web", "crypto.webcrypto.subtle.generateKey", 55): (
        "RSA-PSS", {"hash_algorithm": ["SHA-384"], "key_size": [2048]},
    ),
    ("web", "crypto.webcrypto.subtle.generateKey", 60): ("ECDSA", {"curve": ["P-521"]}),
    ("web", "crypto.webcrypto.subtle.digest", 61): ("SHA-512", {}),
    ("seal", "crypto.scryptSync", 7): ("scrypt", {"output_size": [24], "iterations": [16384]}),
    ("seal", "crypto.createCipheriv", 8): ("AES-192-CBC", {}),
}  # fmt: skip


def _lines() -> dict[tuple[str, str], int]:
    """(file, address) -> line, from the facts (a call site carries its address)."""
    out = {}
    for path in sorted(APP.glob("*.js")):
        for fact in js_facts(path.read_bytes(), path.name).facts:
            out[(path.name, str(fact["address"]))] = int(cast(int, fact["line"]))
    return out


def _sites(path: Path) -> dict[tuple[str, str, int], tuple[str, dict[str, list[object]]]]:
    result = pipeline.scan_artifact(
        path, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    lines = _lines()
    return {
        (
            str(s["caller"]),
            str(s["api"]),
            lines[(str(s["file"]).rsplit("/", 1)[-1], str(s["address"]))],
        ): (
            str(s.get("algorithm") or ""),
            {k: v["values"] for k, v in cast(dict[str, Any], s.get("parameters", {})).items()},
        )
        for s in call_sites(list(result.parameters))
    }


def test_the_rules_report_the_values() -> None:
    got = {**_sites(APP / "main.js"), **_sites(APP / "store.js")}
    assert {k: v for k, v in got.items() if k in EXPECTED} == EXPECTED


def _asar(files: dict[str, bytes]) -> bytes:
    """An asar as `@electron/asar` writes it (src/disk.ts, src/pickle.ts)."""
    entries, offset, body = {}, 0, b""
    for name, content in files.items():
        entries[name] = {"size": len(content), "offset": str(offset)}
        offset += len(content)
        body += content
    header = json.dumps({"files": entries}).encode()
    padded = header + b"\0" * (-len(header) % 4)
    header_pickle = struct.pack("<II", 4 + len(padded), len(header)) + padded
    return struct.pack("<II", 4, len(header_pickle)) + header_pickle + body


def test_the_real_asar_holds_the_same_call_sites() -> None:
    """`app.asar` was packed by `@electron/asar` 3.2.17 itself (`npx @electron/asar@3.2.17 pack
    app app.asar`): the independent check of the reader (its header carries `integrity`)."""
    files = {p.name: p.read_bytes() for p in sorted(APP.glob("*.js"))}
    parts = read_asar((HERE / "app.asar").read_bytes())
    assert parts is not None and dict(parts.files) == files and not parts.problems
    got = _sites(HERE / "app.asar")
    assert {k: v for k, v in got.items() if k in EXPECTED} == EXPECTED


def test_an_asar_from_the_format_alone_reads_the_same(tmp_path: Path) -> None:
    files = {p.name: p.read_bytes() for p in sorted(APP.glob("*.js"))}
    archive = tmp_path / "app.asar"
    archive.write_bytes(_asar(files))
    parts = read_asar(archive.read_bytes())
    assert parts is not None and dict(parts.files) == files


def _sea_blob(code_path: str, code: bytes, *, v22: bool) -> bytes:
    """A NODE_SEA_BLOB as Node's SeaSerializer writes it (src/node_sea.cc)."""
    head = struct.pack("<II", 0x143DA20, 1) + (b"\0" if v22 else b"")
    path = code_path.encode()
    return head + struct.pack("<Q", len(path)) + path + struct.pack("<Q", len(code)) + code


def test_a_single_executable_app_yields_its_script() -> None:
    code = (APP / "main.js").read_bytes()
    for v22 in (False, True):
        image = (
            b"MZ"
            + b"\0" * 64
            + SEA_FUSE_SET
            + b"\0" * 32
            + _sea_blob("C:\\app\\main.js", code, v22=v22)
        )
        parts = read_node_sea(image)
        assert parts is not None and parts.files == [("main.js", code)]
    assert (
        read_node_sea(
            b"MZ" + SEA_FUSE_SET.replace(b":1", b":0") + _sea_blob("m.js", code, v22=True)
        )
        is None
    )
