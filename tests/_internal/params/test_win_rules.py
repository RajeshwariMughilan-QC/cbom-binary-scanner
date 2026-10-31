"""The Windows (CNG, CryptoAPI, Schannel) parameter rules, decoders and their pass, end to end.

No Ghidra here: facts are written in the shape CryptoFacts.java emits, including `mem` (the
constants a caller wrote into memory it passes a pointer to). The corpus run
(crypto-bench/studies/cparams, the w* programs) measures the engine (dossier 0021).
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.emit import emit_cbom
from cbom_binary_scanner._internal.params.apply import apply_rules, unclassified_calls
from cbom_binary_scanner._internal.params.c_api import c_crypto_imports, is_c_crypto_api
from cbom_binary_scanner._internal.params.decode import decode, mem_field
from cbom_binary_scanner._internal.params.ghidra_runner import GhidraOptions, GhidraRun
from cbom_binary_scanner._internal.params.rules import load_rules
from cbom_binary_scanner._internal.params.win_constants_generated import ALG_IDS

REPO = Path(__file__).resolve().parents[3]
FIXTURE = REPO / "tests" / "fixtures" / "native" / "capi_x86_64.exe"
UNISP = "Microsoft Unified Security Protocol Provider"
CALG = {name: value for value, name in ALG_IDS.items()}


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _call(callee: str, *args: list[dict[str, object]], address: str = "1") -> dict[str, object]:
    return {"caller": "f", "callee": callee, "address": address, "args": list(args)}


def _found(facts: list[dict[str, object]]) -> dict[tuple[str, str], tuple[object, ...]]:
    return {(f.rule_id, f.field): f.values for f in apply_rules(facts, load_rules("c"))}


def _cred(pointer: int, protocols: int, version: int = 4) -> dict[str, object]:
    at = 32 if pointer == 4 else 56
    return {"mem": [[0, 4, version], [at, 4, protocols]], "ptr": pointer}


# --- the knowledge ----------------------------------------------------------------------------


def test_generated_files_are_current() -> None:
    assert _script("generate_win_param_rules").main(["--check"]) == 0


def test_every_windows_decision_point_is_read_or_explained() -> None:
    coverage = _script("param_api_coverage").coverage
    for library in ("windows_cng", "windows_cryptoapi", "windows_schannel"):
        assert coverage(library).missing == (), library
    assert coverage("windows_cng").percent == 100.0


def test_struct_layouts_follow_the_pointer_size() -> None:
    generator = _script("generate_win_param_rules")
    base = generator._c._latest("mingw-w64-crypto-headers")
    schannel = (base / "schannel.h").read_text(encoding="utf-8")
    assert generator.layout(schannel, 4)["grbitEnabledProtocols"] == 32
    assert generator.layout(schannel, 8)["grbitEnabledProtocols"] == 56
    assert generator.layout(schannel, 8)["hRootStore"] == 16  # a pointer, 8-aligned


# --- memory a pointer argument points to ------------------------------------------------------


def test_a_field_is_assembled_from_the_bytes_written() -> None:
    bytes_only = [{"mem": [[0, 1, 0x04], [1, 1, 0x80], [2, 1, 0], [3, 1, 0]], "ptr": 8}]
    assert mem_field(bytes_only, 0, 4) == [0x8004]
    one_word = [{"mem": [[8, 8, 0x0000002A00000001]], "ptr": 8}]
    assert mem_field(one_word, 12, 4) == [0x2A]


def test_a_field_written_twice_or_in_part_has_no_value() -> None:
    twice = [{"mem": [[0, 4, 128], [0, 4, 256]], "ptr": 8}]
    part = [{"mem": [[0, 2, 128]], "ptr": 8}]
    assert mem_field(twice, 0, 4) == [] and mem_field(part, 0, 4) == []


# --- decoders ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decoder", "values", "expected"),
    [
        ("cng_algorithm", [{"str": "SHA256"}], ["SHA-256"]),
        ("cng_algorithm", [{"str": "ECDSA_P384"}], ["ECDSA"]),
        ("cng_algorithm", [{"str": "NotAnAlgorithm"}], []),
        ("cng_curve", [{"str": "ECDH_P521"}], ["P-521"]),
        ("cng_curve", [{"str": "AES"}], []),
        ("cng_chaining_mode", [{"str": "ChainingModeGCM"}], ["GCM"]),
        ("cng_curve_name", [{"str": "secP256r1"}], ["P-256"]),
        ("cng_curve_name", [{"str": "secP256k1"}], ["secP256k1"]),  # not P-256
        ("cng_blob", [{"str": "ECCPUBLICBLOB"}], ["EC"]),
        ("capi_alg_id", [{"int": CALG["AES-256"]}], ["AES-256"]),
        ("capi_key_bits", [{"int": (2048 << 16) | 1}], [2048]),
        ("capi_key_bits", [{"int": 1}], []),  # 0 in the upper half: the provider's default
        ("capi_mode_ptr", [{"mem": [[0, 4, 1]], "ptr": 8}], ["CBC"]),
        ("capi_alg_id_ptr", [{"mem": [[0, 4, CALG["SHA-1"]]], "ptr": 4}], ["SHA-1"]),
        ("mem_u32", [{"mem": [[0, 4, 4096]], "ptr": 8}], [4096]),
        ("schannel_protocols", [_cred(8, 0x800 | 0x2000)], ["TLS 1.2, TLS 1.3"]),
        ("schannel_protocols", [_cred(4, 0x400)], ["TLS 1.2"]),  # 32-bit layout
        ("schannel_protocols", [_cred(8, 0)], ["system default"]),
        ("schannel_protocols", [_cred(8, 0x800, version=5)], []),  # SCH_CREDENTIALS: not read
        ("schannel_protocols", [_cred(8, 0x80000000)], []),  # a bit the tables do not know
    ],
)
def test_each_decoder(
    decoder: str, values: list[dict[str, object]], expected: list[object]
) -> None:
    assert decode(decoder, values, load_rules("c")) == expected


# --- rules on calls ---------------------------------------------------------------------------


def test_the_hmac_flag_makes_the_identifier_the_hmac_hash() -> None:
    sha256: list[dict[str, object]] = [{"str": "SHA256"}]
    hmac = _call("BCryptOpenAlgorithmProvider", [], sha256, [{"int": 0}], [{"int": 8}])
    flags: list[dict[str, object]] = [{"int": 0}]
    plain = _call("BCryptOpenAlgorithmProvider", [], sha256, flags, flags, address="2")
    found = _found([hmac, plain])
    assert found[("win.BCryptOpenAlgorithmProvider.hmac", "hash_algorithm")] == ("SHA-256",)
    assert found[("win.BCryptOpenAlgorithmProvider", "algorithm")] == ("SHA-256",)


def test_after_a_64_bit_parameter_32_bit_arguments_are_not_read() -> None:
    """BCryptDeriveKeyPBKDF2(..., ULONGLONG cIterations, ...): Ghidra misplaces it and every later
    argument in 32-bit stdcall code, so there only the salt size (before it) is read."""
    args: list[list[dict[str, object]]] = [
        [], [], [{"int": 8}], [], [{"int": 16}], [{"int": 310000}], [], [{"int": 32}], [{"int": 7}]
    ]  # fmt: skip
    x64 = {"caller": "f", "callee": "BCryptDeriveKeyPBKDF2", "address": "1", "ptr": 8, "args": args}
    x86 = {"caller": "f", "callee": "BCryptDeriveKeyPBKDF2", "address": "2", "ptr": 4, "args": args}
    by_call = {
        (f.address, f.field): f.values
        for f in apply_rules([x64, x86], load_rules("c"))
        if f.source == "argument"
    }
    assert by_call == {
        ("1", "salt_size"): (16,),
        ("1", "iterations"): (310000,),
        ("1", "output_size"): (32,),
        ("2", "salt_size"): (16,),
    }
    generator = _script("generate_win_param_rules")
    assert generator.first_wide_parameter("HANDLE h, ULONG n, ULONGLONG c, PUCHAR p") == 3
    assert generator.first_wide_parameter("HANDLE h, ULONG n") == 0


def test_only_tls_packages_are_read_as_tls() -> None:
    tls = _call("AcquireCredentialsHandleW", [], [{"str": UNISP}], [], [], [_cred(8, 0x800)])
    kerberos = _call("AcquireCredentialsHandleW", [], [{"str": "Kerberos"}], [], [], [{"int": 0}])
    found = _found([tls, kerberos])
    assert found[("win.AcquireCredentialsHandleW.UNISP_NAME", "tls_versions")] == ("TLS 1.2",)
    assert not [k for k in found if k[1] == "tls_versions" and "UNISP" not in k[0]]
    # The Kerberos call is read (no parameter), not a gap; nor is an explained decision point.
    accept = _call("AcceptSecurityContext", [], [], [], [], [])
    calls = [tls, kerberos, accept]
    assert unclassified_calls(calls, load_rules("c"), is_c_crypto_api) == []


# --- end to end on a real PE ------------------------------------------------------------------

_FACTS: tuple[dict[str, object], ...] = (
    _call("CryptGenKey", [{"int": 0}], [{"int": CALG["RSA"]}], [{"int": 0x08000001}], [],
          address="1400014bb"),
    _call("CryptSetKeyParam", [{"int": 0}], [{"int": 4}],
          [{"mem": [[0, 1, 1], [1, 1, 0], [2, 1, 0], [3, 1, 0]], "ptr": 8}], [{"int": 0}],
          address="1400014e8"),
)  # fmt: skip


def test_a_pe_importing_cryptoapi_gets_the_pass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    imports = c_crypto_imports(FIXTURE.read_bytes())
    assert imports is not None and {"CryptGenKey", "CryptSetKeyParam"} <= imports.imported
    seen: list[GhidraOptions] = []

    def fake(binary: Path, options: GhidraOptions) -> GhidraRun:
        seen.append(options)
        return GhidraRun("ok", 1.0, facts=_FACTS)

    monkeypatch.setattr(pipeline, "run_ghidra", fake)
    result = pipeline.scan_artifact(
        FIXTURE,
        logger=logging.getLogger("test"),
        temp_dir_factory=tempfile.TemporaryDirectory,
        ghidra=GhidraOptions(cache_dir=tmp_path),
    )
    (options,) = seen
    listed = Path(options.callers.split(":", 1)[1]).read_text(encoding="utf-8").split()
    assert {"CryptGenKey", "BCryptOpenAlgorithmProvider", "AcquireCredentialsHandleW"} <= set(
        listed
    )
    (report,) = result.parameters
    assert report.language == "c" and report.status == "ok"
    internal: Any = emit_cbom(result).internal
    sites = [s for c in internal["components"] for s in c.get("call_sites", [])]
    sites += internal["unmatched_call_sites"]
    by_api = {s["api"]: s for s in sites}
    assert by_api["CryptGenKey"]["algorithm"] == "RSA"
    assert by_api["CryptGenKey"]["parameters"]["key_size"]["values"] == [2048]
    assert by_api["CryptSetKeyParam"]["parameters"]["mode"]["values"] == ["CBC"]
