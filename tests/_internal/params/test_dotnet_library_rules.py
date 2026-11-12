""".NET library call-site rules read from the libraries' own sources (dossier 0033 part B4).

`dotnet_rules_libs.toml` is generated from vendored NSec, libsodium-core and
Microsoft.IdentityModel.Tokens sources; algorithms come from the libsodium functions a binding
calls, read through this scanner's own libsodium rules. A compiled assembly
(tests/fixtures/managed/dotnet_src/libs/LibUsage.cs) reports the values its calls pass.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites

REPO = Path(__file__).resolve().parents[3]
DLL = REPO / "tests" / "fixtures" / "managed" / "dotnet_dll" / "LibUsage.dll"


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location(
        "generate_dotnet_param_rules_libs_under_test",
        REPO / "scripts" / "generate_dotnet_param_rules_libs.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generated_rules_are_current() -> None:
    assert _generator().main(["--check"]) == 0


def test_a_binding_is_named_by_the_libsodium_functions_only_it_calls() -> None:
    g = _generator()
    sodium = g.Sodium(
        algorithm={"crypto_sign_ed25519_detached": {"Ed25519"},
                   "crypto_sign_ed25519_seed_keypair": {"Ed25519"},
                   "crypto_sign_ed25519ph_final_create": {"Ed25519ph"}},
        implies={}, units={}, operation={}, params={},
    )  # fmt: skip
    ph = {"crypto_sign_ed25519ph_final_create", "crypto_sign_ed25519_seed_keypair"}
    plain = {"crypto_sign_ed25519_detached", "crypto_sign_ed25519_seed_keypair"}
    assert g._algorithm(ph, plain, sodium) == ("Ed25519ph", "")
    assert g._algorithm(plain, ph, sodium) == ("Ed25519", "")
    # nothing it calls names one algorithm: no rule
    assert g._algorithm({"crypto_sign_ed25519_seed_keypair", "crypto_other"}, set(), sodium) == (
        "Ed25519",
        "",
    )
    assert g._algorithm({"crypto_unknown"}, set(), sodium) is None


EXPECTED: dict[tuple[str, str], tuple[str, dict[str, list[object]]]] = {
    # NSec: the algorithm property's class -> its libsodium functions -> the libsodium rules
    ("NsecAes", "AeadAlgorithm.get_Aes256Gcm"): (
        "AES-256-GCM", {"key_size": [256], "mode": ["GCM"], "nonce_size": [12], "tag_size": [16]},
    ),
    ("NsecEd25519", "SignatureAlgorithm.get_Ed25519"): ("Ed25519", {}),
    # a size the property passes the class's constructor (`macSize: 128 / 8`), not libsodium's
    ("NsecHmacTruncated", "MacAlgorithm.get_HmacSha256_128"): (
        "HMAC", {"hash_algorithm": ["SHA-256"], "tag_size": [16]},
    ),
    ("NsecSha512Truncated", "HashAlgorithm.get_Sha512_256"): ("SHA-512", {"output_size": [32]}),
    # Argon2Parameters is a struct filled by field stores: its values are not read
    ("NsecArgon2", "PasswordBasedKeyDerivationAlgorithm.Argon2id"): (
        "Argon2id", {"parallelism": [1], "parameter_set": ["v1.3"], "salt_size": [16]},
    ),
    # Sodium.Core: StrengthArgon.Moderate -> the switch's constants (6 passes, 128 MiB)
    ("SodiumArgonModerate", "PasswordHash.ArgonHashString"): (
        "Argon2",
        {"iterations": [6], "memory_cost": [134217728], "parallelism": [1],
         "parameter_set": ["v1.3"], "salt_size": [16]},
    ),
    # explicit limits; `5` reaches the `long` parameter through conv.i8
    ("SodiumArgonExplicit", "PasswordHash.ArgonHashString"): (
        "Argon2",
        {"iterations": [5], "memory_cost": [1 << 26], "parallelism": [1],
         "parameter_set": ["v1.3"], "salt_size": [16]},
    ),
    ("SodiumAes", "SecretAeadAes.Encrypt"): (
        "AES-256-GCM", {"key_size": [256], "mode": ["GCM"], "nonce_size": [12], "tag_size": [16]},
    ),
    # IdentityModel: a JOSE name or an XML-DSig URI
    ("JwtRs256", "SigningCredentials.<ctor>"): ("RSA-SHA-256", {}),
    ("JwtHmacUri", "SigningCredentials.<ctor>"): ("HMAC-SHA512", {}),
    ("JweRsaOaep", "EncryptingCredentials.<ctor>"): ("RSA-OAEP", {}),
}  # fmt: skip


def test_dotnet_library_calls_report_the_values_passed() -> None:
    result = pipeline.scan_artifact(
        DLL, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    reports = [r for r in result.parameters if r.engine == "bytecode"]
    got = {
        (str(s["caller"]).rsplit(".", 1)[-1], str(s["api"]).rsplit("/", 1)[-1]): (
            s.get("algorithm"),
            {k: v["values"] for k, v in cast(dict[str, Any], s.get("parameters", {})).items()},
        )
        for s in call_sites(reports)
    }
    assert got == EXPECTED
    assert [u.symbol for r in reports for u in r.unclassified] == []
