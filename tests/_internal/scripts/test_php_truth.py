"""PHP call sites against execution truth (dossier 0034).

`tests/fixtures/scripts/php/app/main.php` ran under `truth_hook.php` in the official
php:8.3-cli image: `truth.json` holds the arguments every watched call really received, with its
line (named arguments arrive in php-src's parameter order). The scanner's facts must agree with
every literal value they claim; the rules report the values in `EXPECTED`; the same file inside
`app.phar` -- written by PHP's own `Phar` class, `main.php` gzip-compressed -- reports the same.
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
from cbom_binary_scanner._internal.ingest.script_bundles import read_phar
from cbom_binary_scanner._internal.scripts.php_facts import php_facts

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "php"
MAIN = HERE / "app" / "main.php"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location(
        "generate_php_param_rules_t", REPO / "scripts" / "generate_php_param_rules.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generated_php_rules_are_current() -> None:
    assert _generator().main(["--check"]) == 0


def _known(values: list[dict[str, Any]]) -> list[object]:
    return [next(iter(v.values())) for v in values if set(v) & {"str", "int", "bool"}]


def test_every_value_the_facts_claim_is_the_one_php_received() -> None:
    g = _generator()
    stubs, _ = g.read_stubs(g.base._latest("php-api-sources") / "php-8.3.14")
    facts: dict[tuple[int, str], Any] = {
        (int(cast(int, f["line"])), str(f["callee"])): f
        for f in php_facts(MAIN.read_bytes(), "main.php").facts
    }
    checked = wrong = missing = 0
    for call in TRUTH:
        fact = facts.get((call["line"], call["api"]))
        if fact is None:
            missing += 1
            continue
        names = [n for n, _ in stubs[call["api"]].params]
        for i, real in enumerate(call["args"], start=1):
            claimed: list[object] = []
            if i <= len(fact["args"]):
                claimed = _known(fact["args"][i - 1])
            if not claimed and i <= len(names):  # a named argument
                claimed = _known(fact["kwargs"].get(names[i - 1], []))
            if isinstance(real, dict):
                for key, value in real.items():
                    found = _known(fact["kwargs"].get(f"{i}.{key}", []))
                    checked += bool(found)
                    wrong += bool(found) and found != [value]
            elif claimed:
                checked += 1
                wrong += claimed != [real]
    assert (missing, wrong) == (0, 0)
    assert checked >= 40


EXPECTED = {
    ("keys", "openssl_pkey_new", 12): ("RSA", {"key_size": [3072]}),
    ("keys", "openssl_pkey_new", 13): ("EC", {"curve": ["P-256"]}),
    ("symmetric", "openssl_encrypt", 20): ("AES-256-GCM", {"tag_size": [12]}),
    ("symmetric", "openssl_decrypt", 21): ("AES-256-GCM", {}),
    ("symmetric", "openssl_encrypt", 22): ("AES-128-CBC", {}),  # named arguments
    ("symmetric", "openssl_digest", 23): ("SHA-512", {}),
    ("symmetric", "hash", 24): ("SHA3-256", {}),
    ("symmetric", "hash_hmac", 25): ("HMAC", {"hash_algorithm": ["SHA-384"]}),
    ("symmetric", "md5", 26): ("MD5", {}),
    ("symmetric", "sha1", 27): ("SHA-1", {}),
    # the stub's default digest_algo = "sha1" when the call omits it
    ("kdf", "openssl_pbkdf2", 32): (
        "PBKDF2", {"output_size": [32], "iterations": [600000], "hash_algorithm": ["SHA-1"]},
    ),
    ("kdf", "openssl_pbkdf2", 33): (
        "PBKDF2", {"output_size": [64], "iterations": [210000], "hash_algorithm": ["SHA-512"]},
    ),
    ("kdf", "hash_pbkdf2", 34): ("PBKDF2", {"hash_algorithm": ["SHA-256"], "iterations": [100000]}),
    ("kdf", "password_hash", 35): (
        "Argon2id", {"memory_cost": [64 * 1024 * 1024], "iterations": [4], "parallelism": [1]},
    ),
    ("kdf", "password_hash", 36): ("bcrypt", {"iterations": [2**12]}),
    ("kdf", "password_hash", 37): ("bcrypt", {}),  # PASSWORD_DEFAULT: an alias for bcrypt
    ("kdf", "sodium_crypto_pwhash", 38): (
        "Argon2id", {"iterations": [4], "memory_cost": [1 << 26], "output_size": [32]},
    ),
    ("rsa", "openssl_pkey_new", 43): ("RSA", {"key_size": [2048]}),
    ("rsa", "openssl_public_encrypt", 45): ("RSA", {"padding": ["OAEP"]}),
    ("rsa", "openssl_private_decrypt", 46): ("RSA", {"padding": ["OAEP"]}),
    ("rsa", "openssl_public_encrypt", 47): ("RSA", {"padding": ["PKCS1v15"]}),  # the default
    ("rsa", "openssl_sign", 48): ("", {"hash_algorithm": ["SHA-384"]}),
    ("rsa", "openssl_sign", 49): ("", {"hash_algorithm": ["SHA-1"]}),  # the default
    ("nacl", "sodium_crypto_aead_chacha20poly1305_ietf_encrypt", 55): ("ChaCha20-Poly1305", {}),
}  # fmt: skip


def _sites(path: Path) -> dict[tuple[str, str, int], tuple[str, dict[str, list[object]]]]:
    lines = {
        str(f["address"]): int(cast(int, f["line"]))
        for f in php_facts(MAIN.read_bytes(), "main.php").facts
    }
    result = pipeline.scan_artifact(
        path, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    return {
        (str(s["caller"]), str(s["api"]), lines[str(s["address"])]): (
            str(s.get("algorithm") or ""),
            {k: v["values"] for k, v in cast(dict[str, Any], s.get("parameters", {})).items()},
        )
        for s in call_sites(list(result.parameters))
    }


def test_the_rules_report_the_values() -> None:
    assert _sites(MAIN) == EXPECTED


def test_a_phar_written_by_php_holds_the_same_call_sites() -> None:
    parts = read_phar((HERE / "app.phar").read_bytes())
    assert parts is not None and parts.files == [("main.php", MAIN.read_bytes())]
    assert _sites(HERE / "app.phar") == EXPECTED
