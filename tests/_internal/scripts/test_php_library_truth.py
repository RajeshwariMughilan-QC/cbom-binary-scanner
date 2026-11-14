"""PHP library call sites against execution truth (dossier 0034, milestone 5).

`tests/fixtures/scripts/php/libs/app/main.php` ran in php:8.3-cli with phpseclib 3.0.58 and
firebase/php-jwt 7.0.2 (composer.lock) under an Xdebug function trace (`trace.sh`, filtered to
the library files the rules cover): `trace.xt` holds every such call with its call site's line
and the arguments it really received. The facts must agree with every literal they claim; the
rules (generated from the libraries' own sources) report the values in `EXPECTED`.
"""

from __future__ import annotations

import importlib.util
import logging
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.scripts.php_facts import php_facts

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tests" / "fixtures" / "scripts" / "php" / "libs"
MAIN = HERE / "app" / "main.php"


def test_generated_library_rules_are_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "generate_php_library_rules_t", REPO / "scripts" / "generate_php_library_rules.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def _value(text: str) -> object:
    """One argument as Xdebug prints it: a quoted string, an integer; anything else None."""
    if re.fullmatch(r"'(?:[^'\\]|\\.)*'", text):
        return text[1:-1].replace("\\'", "'").replace("\\\\", "\\")
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return None


def _truth() -> list[dict[str, Any]]:
    """Calls made from main.php: (method, line, arguments) from the trace's entry records."""
    out = []
    for line in (HERE / "trace.xt").read_text(encoding="utf-8").splitlines():
        cols = line.split("\t")
        # entry: level, number, 0, time, memory, function, user?, include, file, line, n, args
        if len(cols) < 11 or cols[2] != "0" or not cols[8].endswith("/app/main.php"):
            continue
        method = re.split(r"::|->", cols[5])[-1]
        if not re.match(r"^(phpseclib3|Firebase)\\", cols[5]):
            continue
        args = cols[11:]
        # A variadic parameter is written as `???` and then the values passed for it
        # (`setPassword('password', 'pbkdf2', ???, 'sha512', ...)`); an omitted default is
        # `???` with nothing after it.
        args = [a for i, a in enumerate(args) if not (a == "???" and i + 1 < len(args))]
        out.append({"function": cols[5], "method": method, "line": int(cols[9]),
                    "args": [_value(a) for a in args]})  # fmt: skip
    return out


def _method(callee: str) -> str:
    return re.split(r"::|->", callee)[-1]


def test_every_value_the_facts_claim_is_the_one_php_received() -> None:
    facts: list[Any] = php_facts(MAIN.read_bytes(), "main.php").facts
    truth = _truth()
    assert len(truth) == 17  # every library call main.php makes
    checked = wrong = missing = 0
    for call in truth:
        found = [
            f for f in facts
            if f["line"] == call["line"] and _method(str(f["callee"])) == call["method"]
        ]  # fmt: skip
        if len(found) != 1:
            missing += 1
            continue
        for i, real in enumerate(call["args"]):
            claimed = found[0]["args"][i] if i < len(found[0]["args"]) else []
            literals = [next(iter(v.values())) for v in claimed if set(v) & {"str", "int"}]
            if literals and real is not None:
                checked += 1
                wrong += literals != [real]
    assert (missing, wrong) == (0, 0)
    assert checked >= 15


EXPECTED: dict[tuple[str, int], tuple[str, dict[str, list[object]]]] = {
    ("RSA::createKey", 19): ("RSA", {"key_size": [2048]}),  # BITS = 1024 + 1024
    ("RSA::createKey", 22): ("RSA", {"key_size": [2048]}),  # the declared default $bits = 2048
    # RSA::ENCRYPTION_OAEP (= 1, whose docblock says OAEP), then a hash on the same key
    ("RSA::createKey->withPadding", 20): ("RSA", {"padding": ["OAEP"]}),
    ("RSA::createKey->withPadding->withHash", 20): ("RSA", {"hash_algorithm": ["SHA-256"]}),
    ("RSA::createKey->getPublicKey->withMGFHash", 21): ("RSA", {"hash_algorithm": ["SHA-384"]}),
    ("EC::createKey", 23): ("EC", {"curve": ["P-384"]}),
    ("EC::createKey", 24): ("EC", {"curve": ["Ed25519"]}),
    ("AES::__construct", 29): ("AES", {"mode": ["GCM"]}),
    ("AES::__construct->setKeyLength", 30): ("AES", {"key_size": [256]}),
    ("AES::__construct->setPassword", 31): (
        "PBKDF2", {"hash_algorithm": ["SHA-512"], "iterations": [5000], "output_size": [32]},
    ),
    ("TripleDES::__construct", 32): ("DES-EDE3", {"mode": ["CBC"]}),
    ("Hash::__construct", 33): ("SHA-384", {}),
    ("Hash::__construct", 34): ("SHA-256", {}),  # the declared default $hash = 'sha256'
    ("JWT::encode", 39): ("HMAC-SHA-512", {}),
    ("Key::__construct", 40): ("HMAC-SHA-512", {}),
}  # fmt: skip


def _sites() -> dict[tuple[str, int], tuple[str, dict[str, list[object]]]]:
    lines = {
        str(f["address"]): int(cast(int, f["line"]))
        for f in php_facts(MAIN.read_bytes(), "main.php").facts
    }
    result = pipeline.scan_artifact(
        MAIN, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    return {
        (str(s["api"]).rsplit("\\", 1)[-1], lines[str(s["address"])]): (
            str(s.get("algorithm") or ""),
            {k: v["values"] for k, v in cast(dict[str, Any], s.get("parameters", {})).items()},
        )
        for s in call_sites(list(result.parameters))
    }


def test_the_rules_report_the_values() -> None:
    assert _sites() == EXPECTED
