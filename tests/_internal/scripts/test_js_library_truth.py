"""JavaScript library call sites against execution truth (dossier 0034, milestone 5).

`tests/fixtures/scripts/node/libs/app/main.js` ran in the official node:22 image with the
libraries pinned in its package.json / package-lock.json, under `truth_hook.js`: `truth.json`
holds the arguments every watched call really received, with its line. Library objects passed
as arguments were recorded by name (`CryptoJS.algo.SHA256`, what `forge.md.sha256.create()`
returned). The facts must agree with every value they claim; the rules (generated from the
libraries' own declarations) report the values in `EXPECTED`.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.scripts.js_facts import js_facts

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "node" / "libs"
MAIN = HERE / "app" / "main.js"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))


def test_generated_library_rules_are_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "generate_js_library_rules_t", REPO / "scripts" / "generate_js_library_rules.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def _known(values: list[dict[str, Any]]) -> list[object]:
    """What a fact claims about one argument, in truth.json's terms."""
    out: list[object] = []
    for v in values:
        if set(v) & {"str", "int", "bool"}:
            out.append(next(iter(v[k] for k in ("str", "int", "bool") if k in v)))
        elif "name" in v:
            out.append({"name": v["name"]})
        elif "call" in v:
            out.append({"call": v["call"]})
        elif "tuple" in v:
            items = [_known(x) for x in v["tuple"]]
            if all(len(i) == 1 for i in items):
                out.append([i[0] for i in items])
    return out


def _compare(
    claimed: dict[str, list[dict[str, Any]]], real: object, prefix: str
) -> tuple[int, int]:
    """(checked, wrong) for one argument: a literal, or an object literal's properties."""
    checked = wrong = 0
    if isinstance(real, dict) and not ({"name", "call"} & set(real)):
        for key, value in real.items():
            c, w = _compare(claimed, value, f"{prefix}.{key}")
            checked, wrong = checked + c, wrong + w
        return checked, wrong
    known = _known(claimed.get(prefix, []))
    if known and all(isinstance(k, dict) for k in known) and not isinstance(real, dict):
        # `argon2.argon2id`, what `jwt.sign` returned: where the value came from, not a literal
        # (its meaning is checked through the decoded value in EXPECTED).
        return 0, 0
    if known:
        return 1, int(known != [real])
    return 0, 0


def test_every_value_the_facts_claim_is_the_one_the_library_received() -> None:
    facts: list[Any] = js_facts(MAIN.read_bytes(), "main.js").facts
    checked = wrong = missing = 0
    for call in TRUTH:
        found = [f for f in facts if f["line"] == call["line"] and f["callee"] == call["api"]]
        if len(found) != 1:
            missing += 1
            continue
        fact = found[0]
        for i, real in enumerate(call["args"], start=1):
            claimed = {str(i): fact["args"][i - 1] if i <= len(fact["args"]) else []}
            claimed |= dict(fact["kwargs"])
            c, w = _compare(claimed, real, str(i))
            checked, wrong = checked + c, wrong + w
    assert (missing, wrong) == (0, 0)
    assert checked >= 40


EXPECTED: dict[tuple[str, int], tuple[str, dict[str, list[object]]]] = {
    ("jsonwebtoken.sign", 19): ("HMAC-SHA-384", {}),
    ("jsonwebtoken.verify", 20): ("HMAC-SHA-384", {}),  # algorithms: ["HS384"]
    ("jose.generateKeyPair", 21): ("RSA-PSS-SHA-256", {"key_size": [3072]}),
    ("jose.generateKeyPair", 22): ("ECDSA-P-384-SHA-384", {}),
    ("jose.generateKeyPair", 23): ("EdDSA", {"curve": ["Ed25519"]}),
    ("jose.generateSecret", 24): ("HMAC-SHA-512", {}),
    ("jose.SignJWT.setProtectedHeader", 25): ("RSA-PSS-SHA-256", {}),
    ("jose.CompactSign.setProtectedHeader", 27): ("HMAC-SHA-256", {}),
    ("crypto-js.AES.encrypt", 31): ("AES", {}),
    ("crypto-js.TripleDES.encrypt", 32): ("DES-EDE3", {}),
    ("crypto-js.SHA256", 33): ("SHA-256", {}),
    ("crypto-js.SHA512", 34): ("SHA-512", {}),
    ("crypto-js.MD5", 35): ("MD5", {}),
    ("crypto-js.HmacSHA256", 36): ("HMAC-SHA-256", {}),
    # keySize is in 32-bit words: 256 / 32 = 8 words = 32 bytes
    ("crypto-js.PBKDF2", 37): (
        "PBKDF2", {"output_size": [32], "iterations": [10000], "hash_algorithm": ["SHA-256"]},
    ),
    ("crypto-js/pbkdf2", 38): (
        "PBKDF2", {"output_size": [16], "iterations": [2000], "hash_algorithm": ["SHA-512"]},
    ),
    ("node-forge.pki.rsa.generateKeyPair", 42): ("RSA", {"key_size": [1024]}),
    ("node-forge.pki.rsa.generateKeyPair", 43): ("RSA", {"key_size": [1024]}),
    ("node-forge.pki.ed25519.generateKeyPair", 44): ("Ed25519", {}),
    # the digest object a call made is its own site and the PBKDF2's hash
    ("node-forge.md.sha256.create", 45): ("SHA-256", {}),
    ("node-forge.pkcs5.pbkdf2", 45): (
        "PBKDF2", {"iterations": [1000], "output_size": [32], "hash_algorithm": ["SHA-256"]},
    ),
    ("node-forge.cipher.createCipher", 46): ("AES-GCM", {}),
    ("node-forge.md.sha384.create", 47): ("SHA-384", {}),
    # bcrypt's cost is log2 of its expansion rounds: 12 -> 4096
    ("bcrypt.hashSync", 51): ("bcrypt", {"iterations": [4096]}),
    ("bcrypt.genSalt", 52): ("bcrypt", {"iterations": [1024]}),
    ("bcryptjs.hashSync", 53): ("bcrypt", {"iterations": [256]}),
    ("bcryptjs.genSaltSync", 54): ("bcrypt", {"iterations": [512]}),
    # memoryCost is in KiB: 19456 KiB
    ("argon2.hash", 55): (
        "Argon2id",
        {"memory_cost": [19922944], "iterations": [2], "parallelism": [1], "output_size": [32]},
    ),
    ("argon2.hash", 56): ("Argon2i", {}),
}  # fmt: skip


def _sites() -> dict[tuple[str, int], tuple[str, dict[str, list[object]]]]:
    lines = {
        str(f["address"]): int(cast(int, f["line"]))
        for f in js_facts(MAIN.read_bytes(), "main.js").facts
    }
    result = pipeline.scan_artifact(
        MAIN, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    return {
        (str(s["api"]), lines[str(s["address"])]): (
            str(s.get("algorithm") or ""),
            {k: v["values"] for k, v in cast(dict[str, Any], s.get("parameters", {})).items()},
        )
        for s in call_sites(list(result.parameters))
    }


def test_the_rules_report_the_values() -> None:
    assert _sites() == EXPECTED
