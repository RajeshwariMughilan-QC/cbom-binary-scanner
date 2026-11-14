"""Ruby library call sites against execution truth (dossier 0034, milestone 5).

`tests/fixtures/scripts/ruby/libs/app/main.rb` ran in ruby:3.3 with jwt 3.3.0, bcrypt 3.1.22
and rbnacl 7.1.2 (Gemfile.lock, libsodium 1.0.18) under `truth_hook.rb`: `truth.json` holds the
arguments every watched call really received, with its line. The facts must agree with every
literal they claim; the rules (generated from the libraries' own sources) report `EXPECTED`.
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
HERE = REPO / "tests" / "fixtures" / "scripts" / "ruby" / "libs"
MAIN = HERE / "app" / "main.rb"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))


def test_generated_library_rules_are_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "generate_ruby_library_rules_t", REPO / "scripts" / "generate_ruby_library_rules.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def _literals(values: list[dict[str, Any]]) -> list[object]:
    return [next(iter(v.values())) for v in values if set(v) & {"str", "int", "bool"}]


def test_every_value_the_facts_claim_is_the_one_ruby_received() -> None:
    facts: list[Any] = ruby_facts(MAIN.read_bytes(), "main.rb").facts
    checked = wrong = missing = 0
    for call in TRUTH:
        found = [f for f in facts if f["line"] == call["line"] and f["callee"] == call["api"]]
        if len(found) != 1:
            missing += 1
            continue
        fact = found[0]
        pairs = [(fact["args"][i] if i < len(fact["args"]) else [], real)
                 for i, real in enumerate(call["args"])]  # fmt: skip
        pairs += [(fact["kwargs"].get(k, []), real) for k, real in call["kwargs"].items()]
        for claimed, real in pairs:
            literals = _literals(claimed)
            if literals and real is not None:
                checked += 1
                wrong += literals != [real]
    assert (len(TRUTH), missing, wrong) == (10, 0, 0)
    assert checked >= 14


EXPECTED = {
    ("JWT.encode", 14): ("HMAC-SHA-384", {}),
    ("JWT.encode", 15): ("HMAC-SHA-256", {}),  # the declared default algorithm = 'HS256'
    ("BCrypt::Password.create", 19): ("bcrypt", {"iterations": [1024]}),  # cost: 10
    ("BCrypt::Engine.generate_salt", 20): ("bcrypt", {"iterations": [32]}),  # cost 5
    # libsodium picks N = 16384, r = 8 from opslimit 2**19 / memlimit 2**24: 128 * r * N bytes
    ("RbNaCl::PasswordHash.scrypt", 22): (
        "scrypt", {"iterations": [16384], "memory_cost": [16777216], "output_size": [32]},
    ),
    ("RbNaCl::PasswordHash.argon2id", 24): (
        "Argon2id", {"iterations": [3], "memory_cost": [67108864], "output_size": [48]},
    ),
    ("RbNaCl::PasswordHash.argon2i", 25): (
        "Argon2i", {"iterations": [4], "memory_cost": [33554432], "output_size": [32]},
    ),
    ("RbNaCl::SecretBox.new", 29): ("XSalsa20-Poly1305", {}),
    ("RbNaCl::Box.new", 30): ("X25519-XSalsa20-Poly1305", {}),
    ("RbNaCl::SigningKey.generate", 31): ("Ed25519", {}),
}  # fmt: skip


def _sites() -> dict[tuple[str, int], tuple[str, dict[str, list[object]]]]:
    lines = {
        str(f["address"]): int(cast(int, f["line"]))
        for f in ruby_facts(MAIN.read_bytes(), "main.rb").facts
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
