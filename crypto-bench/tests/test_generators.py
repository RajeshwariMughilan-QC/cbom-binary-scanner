"""Generator self-consistency: every snippet's expectation resolves in the vocabulary and its evidence call is in the generated source."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "generators"))
sys.path.insert(0, str(ROOT / "generators" / "native"))


def registries():
    import snip_c_libs
    import snip_openssl
    class O:  # noqa
        pre, S, defs = snip_openssl.PRE, snip_openssl.S, []
    return {"openssl": O, **snip_c_libs.LIBS}


def test_every_snippet_expectation_resolves(vocab):
    bad = []
    for lib, reg in registries().items():
        for k, s in reg.S.items():
            for alg, params in s["gt"]:
                c = vocab.resolve(alg, params)
                if not c:
                    bad.append((lib, k, alg))
    assert not bad, bad


def test_evidence_call_appears_in_generated_source():
    import programs
    miss = []
    for lib, reg in registries().items():
        for k, s in reg.S.items():
            src = programs.compose(reg, [k])
            if s["call"] not in src:
                miss.append((lib, k))
    assert not miss, miss


def test_linked_only_variant_references_symbol_without_calling_it():
    import programs
    reg = registries()["libsodium"]
    src = programs.compose(reg, ["hash_sha256"], "hash_sha512")
    assert "linked_only_sink = (void *)crypto_hash_sha512" in src and "run_hash_sha512" not in src


def test_snippet_keys_are_unique_and_identifier_safe():
    import re
    for lib, reg in registries().items():
        for k in reg.S:
            assert re.fullmatch(r"[a-z0-9_]+", k), (lib, k)
