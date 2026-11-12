"""The liboqs parameter rules (dossier 0025): generation from the vendored headers, soname
families, the identifier decoders and the per-algorithm export rules.

No Ghidra here: facts are written in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/cparams, q* programs) measures the engine on real binaries.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params import liboqs_tables
from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.c_api import CImports, is_c_crypto_api
from cbom_binary_scanner._internal.params.rules import load_rules

REPO = Path(__file__).resolve().parents[3]


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _call(
    callee: str, *args: list[dict[str, object]], abi: tuple[str, ...] = ()
) -> dict[str, object]:
    return {"caller": "f", "callee": callee, "address": "1", "args": list(args), "abi": list(abi)}


def _fields(*facts: dict[str, object]) -> dict[str, set[object]]:
    out: dict[str, set[object]] = {}
    for f in apply_rules(facts, load_rules("c")):
        out.setdefault(f.field, set()).update(f.values)
    return out


def _name(text: str) -> list[dict[str, object]]:
    return [{"str": text}]


@pytest.fixture(scope="module")
def generator() -> Any:
    return _script("generate_c_param_rules_liboqs")


def test_generated_files_are_current(generator: Any) -> None:
    assert generator.main(["--check"]) == 0


def test_every_export_of_the_newest_release_maps_to_an_identifier(generator: Any) -> None:
    """Dossier 0025 section 3.4: of 0.16.0's per-algorithm exports, 1635 map to an identifier
    macro and 12 name only a family (`OQS_SIG_STFL_alg_xmss_sign`)."""
    root = generator.base._latest("liboqs-api-headers")
    release = generator.read_release(root / "0.16.0")
    assert release.soname == "liboqs.so.9"
    assert len(release.exports) == 1635
    assert len(release.family_level) == 12


def test_sonames_name_families() -> None:
    assert liboqs_tables.family_tags(["liboqs.so.5", "libc.so.6"]) == {"liboqs-so5"}
    assert liboqs_tables.family_tags(["/usr/lib64/liboqs.so.9"]) == {"liboqs-so9"}
    assert liboqs_tables.family_tags(["libc.so.6"]) == frozenset()
    assert CImports(frozenset(), frozenset(), ("liboqs.so.7",)).abi == {"liboqs-so7"}


def test_the_same_name_by_release_family() -> None:
    """ML-KEM-768 is the FIPS 203 draft in 0.10 (liboqs.so.5) and FIPS 203 from 0.11; with no
    soname the edition is not claimed."""
    draft = _fields(_call("OQS_KEM_new", _name("ML-KEM-768"), abi=("liboqs-so5",)))
    assert draft == {"algorithm": {"ML-KEM-768"}, "edition": {"FIPS 203 draft"}}
    final = _fields(_call("OQS_KEM_new", _name("ML-KEM-768"), abi=("liboqs-so6",)))
    assert final["edition"] == {"FIPS 203"}
    unknown = _fields(_call("OQS_KEM_new", _name("ML-KEM-768")))
    assert unknown == {"algorithm": {"ML-KEM-768"}}


def test_a_name_whose_meaning_changed_inside_a_soname_keeps_only_the_agreed_fields() -> None:
    """FrodoKEM-640-AES: the ephemeral variant until 0.15, the salted one in 0.16; both are
    liboqs.so.9, so the edition stays unread there."""
    so9 = _fields(_call("OQS_KEM_new", _name("FrodoKEM-640-AES"), abi=("liboqs-so9",)))
    assert so9 == {"algorithm": {"FrodoKEM-640-AES"}}
    so8 = _fields(_call("OQS_KEM_new", _name("FrodoKEM-640-AES"), abi=("liboqs-so8",)))
    assert so8["edition"] == {"NIST round 3"}


def test_signature_names_slh_dsa_and_stateful_parameter_sets() -> None:
    pure = _fields(_call("OQS_SIG_new", _name("SLH_DSA_PURE_SHA2_128S")))
    assert pure == {"algorithm": {"SLH-DSA-SHA2-128s"}, "edition": {"FIPS 205"}}
    prehash = _fields(_call("OQS_SIG_new", _name("SLH_DSA_SHA2_512_256_PREHASH_SHAKE_256F")))
    assert prehash["algorithm"] == {"HashSLH-DSA-SHAKE-256f"}
    assert prehash["hash_algorithm"] == {"SHA-512/256"}
    lms = _fields(_call("OQS_SIG_STFL_SECRET_KEY_new", _name("LMS_SHA256_H10_W4")))
    assert lms == {"algorithm": {"LMS"}, "parameter_set": {"LMS_SHA256_H10_W4"}}
    xmssmt = _fields(_call("OQS_SIG_STFL_new", _name("XMSSMT-SHA2_20/2_256")))
    assert xmssmt["algorithm"] == {"XMSS^MT"}


def test_a_name_no_release_defines_is_reported_as_written() -> None:
    """At run time liboqs would refuse it, but the program still names it (inventory)."""
    assert _fields(_call("OQS_KEM_new", _name("NotAKem-1"))) == {"algorithm": {"NotAKem-1"}}


def test_a_name_chosen_at_run_time_gives_no_value() -> None:
    assert _fields(_call("OQS_KEM_new", [])) == {}


def test_per_algorithm_exports_name_their_algorithm() -> None:
    draft = _fields(_call("OQS_KEM_ml_kem_768_ipd_encaps", [], [], []))
    assert draft == {"algorithm": {"ML-KEM-768"}, "edition": {"FIPS 203 draft"}}
    found = apply_rules([_call("OQS_SIG_ml_dsa_65_sign", [])], load_rules("c"))
    assert {f.operation for f in found} == {"sign"}
    assert {f.values for f in found if f.field == "algorithm"} == {("ML-DSA-65",)}
    stateful = _fields(_call("OQS_SECRET_KEY_XMSS_SHA256_H10_new"))
    assert stateful == {"algorithm": {"XMSS"}, "parameter_set": {"XMSS-SHA2_10_256"}}


def test_probes_are_not_use_and_factories_are_decision_points() -> None:
    """Decision 2: `OQS_KEM_alg_is_enabled(name)` asks, it does not use."""
    assert _fields(_call("OQS_KEM_alg_is_enabled", _name("ML-KEM-768"))) == {}
    assert is_c_crypto_api("OQS_KEM_new")
    assert not is_c_crypto_api("OQS_KEM_alg_is_enabled")


def test_api_coverage_of_the_knowledge_base() -> None:
    coverage = _script("param_api_coverage").coverage("liboqs")
    assert coverage.percent == 100.0  # 4/4 decision points, 2026-11-10


def test_every_rule_names_a_function_a_release_declares(generator: Any) -> None:
    """Each liboqs rule's function is an `OQS_API` export of some vendored release, or one of
    the factories, whose generic header declares the name argument a rule reads."""
    root = generator.base._latest("liboqs-api-headers")
    exports: set[str] = set()
    factories: set[str] = set()
    for directory in root.iterdir():
        if not directory.is_dir():
            continue
        exports |= set(generator.read_release(directory).exports)
        for kind, names in generator.FACTORIES.items():
            header = directory / "src" / kind / f"{kind}.h"
            if header.is_file():
                text = header.read_text(encoding="utf-8")
                factories |= {n for n in names if f"{n}(const char *method_name)" in text}
    problems = [
        f"{rule.id}: {symbol}"
        for rule in load_rules("c").rules
        if rule.id.startswith("liboqs.")
        for symbol in rule.symbols
        if symbol not in exports
        and not (symbol in factories and {p.arg for p in rule.params} == {1})
    ]
    assert problems == []


def test_an_openssl_provider_module_provides_rather_than_uses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Decision 3: oqs-provider's names are what it offers applications (usage
    library-internal), recognised by its `OSSL_provider_init` export."""
    from types import SimpleNamespace

    from cbom_binary_scanner._internal import pipeline

    def image(*names: str) -> object:
        exports = [SimpleNamespace(name=n) for n in names]
        return SimpleNamespace(exports=exports, dynsym=[])

    monkeypatch.setattr(pipeline, "read_image", lambda data: image("OSSL_provider_init"))
    assert pipeline._is_openssl_provider(b"")
    monkeypatch.setattr(pipeline, "read_image", lambda data: image("OQS_KEM_new"))
    assert not pipeline._is_openssl_provider(b"")
    monkeypatch.setattr(pipeline, "read_image", lambda data: None)
    assert not pipeline._is_openssl_provider(b"")
