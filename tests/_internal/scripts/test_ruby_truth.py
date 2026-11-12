"""Ruby call sites against execution truth (dossier 0034).

`tests/fixtures/scripts/ruby/app/lib/vault.rb` ran under `truth_hook.rb` in the official ruby:3.3
image: `truth.json` holds the positional and keyword arguments every watched call really
received, with its line. The scanner's facts must agree with every literal value they claim;
the rules report the values in `EXPECTED`; the same file inside `vault-1.0.0.gem` -- built by
`gem build` itself -- reports the same.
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
from cbom_binary_scanner._internal.scripts.ruby_facts import ruby_facts

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "ruby"
VAULT = HERE / "app" / "lib" / "vault.rb"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))


def test_generated_ruby_rules_are_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "generate_ruby_param_rules_t", REPO / "scripts" / "generate_ruby_param_rules.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def _known(values: list[dict[str, Any]]) -> list[object]:
    out: list[object] = []
    for v in values:
        if set(v) & {"str", "int", "bool"}:
            out.append(next(iter(v.values())))
        elif "symbol" in v:
            out.append({"symbol": v["symbol"]})
    return out


def _method(callee: str) -> str:
    return callee.replace("#", ".").rsplit(".", 1)[-1]


# Calls the hook saw that the library makes on the caller's behalf, recorded at the caller's
# line: `RSA.new(size)` is `generate(*args)` (lib/openssl/pkey.rb, `def new`), and
# `Digest::Class.hexdigest` is `Digest::Class.new(*parameters)...` (digest.rbs). Their
# arguments are checked against the call written in the source.
DELEGATED = {
    "OpenSSL::PKey::RSA.generate": "OpenSSL::PKey::RSA.new",
    "OpenSSL::Digest.new": "OpenSSL::Digest::SHA512.hexdigest",
}


def test_every_value_the_facts_claim_is_the_one_ruby_received() -> None:
    facts: list[Any] = ruby_facts(VAULT.read_bytes(), "vault.rb").facts
    checked = wrong = missing = 0
    for call in TRUTH:
        found = [
            f for f in facts
            if f["line"] == call["line"] and _method(str(f["callee"])) == _method(call["api"])
        ] or [
            f for f in facts
            if f["line"] == call["line"] and f["callee"] == DELEGATED.get(call["api"])
        ]  # fmt: skip
        if len(found) != 1:
            missing += 1
            continue
        fact = found[0]
        for i, real in enumerate(call["args"], start=1):
            claimed = _known(fact["args"][i - 1]) if i <= len(fact["args"]) else []
            if claimed and real is not None:
                checked += 1
                wrong += claimed != [real]
        for key, real in call["kwargs"].items():
            claimed = _known(fact["kwargs"].get(key, []))
            if claimed and real is not None:
                checked += 1
                wrong += claimed != [real]
    assert (missing, wrong) == (0, 0)
    assert checked >= 25


EXPECTED = {
    ("Vault.keys", "OpenSSL::PKey::RSA.new", 12): ("RSA", {"key_size": [3072]}),
    ("Vault.keys", "OpenSSL::PKey::RSA.generate", 13): ("RSA", {"key_size": [2048]}),
    ("Vault.keys", "OpenSSL::PKey::EC.generate", 14): ("EC", {"curve": ["P-256"]}),
    ("Vault.symmetric", "OpenSSL::Cipher.new", 18): ("AES-256-GCM", {}),
    # a setter takes the algorithm of the object it sets
    ("Vault.symmetric", "OpenSSL::Cipher.new#iv_len=", 21): ("AES-256-GCM", {"nonce_size": [12]}),
    ("Vault.symmetric", "OpenSSL::Digest.new", 22): ("SHA-384", {}),
    ("Vault.symmetric", "OpenSSL::Digest::SHA512.hexdigest", 23): ("SHA-512", {}),
    ("Vault.symmetric", "Digest::SHA256.hexdigest", 24): ("SHA-256", {}),
    ("Vault.symmetric", "OpenSSL::HMAC.hexdigest", 25): ("HMAC", {"hash_algorithm": ["SHA-256"]}),
    ("Vault.kdf", "OpenSSL::KDF.pbkdf2_hmac", 29): (
        "PBKDF2", {"iterations": [600000], "output_size": [32], "hash_algorithm": ["SHA-256"]},
    ),
    ("Vault.kdf", "OpenSSL::KDF.scrypt", 30): (
        "scrypt", {"iterations": [16384], "parallelism": [2], "output_size": [64]},
    ),
    ("Vault.kdf", "OpenSSL::KDF.hkdf", 31): (
        "HKDF", {"output_size": [48], "hash_algorithm": ["SHA-384"]},
    ),
    ("Vault.kdf", "OpenSSL::PKCS5.pbkdf2_hmac", 32): (
        "PBKDF2", {"iterations": [210000], "output_size": [64], "hash_algorithm": ["SHA-512"]},
    ),
    ("Vault.rsa", "OpenSSL::PKey::RSA.generate", 36): ("RSA", {"key_size": [2048]}),
    ("Vault.rsa", "OpenSSL::PKey::RSA.generate#public_encrypt", 37): ("RSA", {"padding": ["OAEP"]}),
    ("Vault.rsa", "OpenSSL::PKey::RSA.generate#private_decrypt", 38): (
        "RSA", {"padding": ["OAEP"]},
    ),
    # a digest built in place: its name is the signature's hash; it is its own site too
    ("Vault.rsa", "OpenSSL::PKey::RSA.generate#sign", 39): ("RSA", {"hash_algorithm": ["SHA-256"]}),
    ("Vault.rsa", "OpenSSL::Digest.new", 39): ("SHA-256", {}),
    ("Vault.rsa", "OpenSSL::PKey::RSA.generate#sign_pss", 40): (
        "RSA-PSS", {"hash_algorithm": ["SHA-384"]},
    ),
    ("Vault.tls", "OpenSSL::SSL::SSLContext.new", 44): ("TLS", {}),
    ("Vault.tls", "OpenSSL::SSL::SSLContext.new#min_version=", 45): (
        "TLS", {"tls_versions": ["TLS 1.2"]},
    ),
    ("Vault.tls", "OpenSSL::SSL::SSLContext.new#max_version=", 46): (
        "TLS", {"tls_versions": ["TLS 1.3"]},
    ),
    ("Vault.tls", "OpenSSL::SSL::SSLContext.new#ciphers=", 47): (
        "TLS", {"cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]},
    ),
}  # fmt: skip


def _sites(path: Path) -> dict[tuple[str, str, int], tuple[str, dict[str, list[object]]]]:
    lines = {
        str(f["address"]): int(cast(int, f["line"]))
        for f in ruby_facts(VAULT.read_bytes(), "vault.rb").facts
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
    assert _sites(VAULT) == EXPECTED


def test_a_gem_built_by_rubygems_holds_the_same_call_sites() -> None:
    assert _sites(HERE / "vault-1.0.0.gem") == EXPECTED


def test_a_gem_names_itself_and_leaves_no_unread_files() -> None:
    result = pipeline.scan_artifact(
        HERE / "vault-1.0.0.gem",
        logger=logging.getLogger("test"),
        temp_dir_factory=tempfile.TemporaryDirectory,
    )
    assert [(fp.name, fp.ecosystem, fp.version, fp.source) for fp in result.libraries] == [
        ("vault", "gem", "1.0.0", "gem_metadata")
    ]
    assert [c.flag.value for c in result.coverage] == ["releaseArchive"]
