"""`x1/network_policy_generated.py` (dossier 0009): it is what the vendored sources say, and
the SSH classification tables in `artifact_config/ssh_config.py` name only registered things."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from cbom_binary_scanner._internal.artifact_config import ssh_config
from cbom_binary_scanner._internal.x1 import network_policy_generated as policy

REPO_ROOT = Path(__file__).resolve().parents[3]


def _generator() -> Any:
    path = REPO_ROOT / "scripts" / "generate_network_policy.py"
    spec = importlib.util.spec_from_file_location("generate_network_policy_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generated_file_is_current() -> None:
    generator = _generator()
    rendered = generator.ruff_format(generator.render())
    assert policy.__file__ is not None
    assert Path(policy.__file__).read_text(encoding="utf-8") == rendered


def test_the_mozilla_minimum_is_the_vendored_one() -> None:
    assert policy.MOZILLA_GUIDELINES_VERSION == "6.0"
    assert policy.MOZILLA_MIN_DH_BITS == 2048
    assert set(policy.MOZILLA_TLS_VERSIONS) == {"modern", "intermediate"}


def test_every_ssh_audit_failure_cited_has_text() -> None:
    cited = {
        f for section in policy.SSH_ALGORITHMS.values() for fails in section.values() for f in fails
    }
    assert cited <= set(policy.SSH_FAILURE_TEXT)
    assert set(policy.SSH_FAILURE_TEXT) >= ssh_config._COUNTED_FAILURES


def test_the_flagged_names_of_the_roadmap_gate_are_in_both_sources() -> None:
    for section, name in (
        ("kex", "diffie-hellman-group1-sha1"),
        ("key", "ssh-rsa"),
        ("enc", "3des-cbc"),
        ("mac", "hmac-md5"),
        ("mac", "hmac-sha1-96"),
    ):
        assert name in policy.IANA_SSH_NAMES[section], (section, name)
        assert any(f in ssh_config._COUNTED_FAILURES for f in policy.SSH_ALGORITHMS[section][name])
    assert policy.IANA_SSH_KEX_STATUS["diffie-hellman-group1-sha1"] == "SHOULD NOT"
    assert {"arcfour", "arcfour128", "arcfour256", "des-cbc"} <= policy.IANA_SSH_HISTORIC["enc"]


def test_ssh_algorithm_names_the_parser_maps_are_registered_names() -> None:
    """Every name that `algorithms_of` can map for the registry's own entries is itself a
    registered name; the rules are patterns, and this is what stops a pattern from claiming
    a name nobody registered."""
    for section in ("kex", "key", "enc", "mac"):
        known = set(policy.SSH_ALGORITHMS[section]) | set(policy.IANA_SSH_NAMES[section])
        mapped = [n for n in known if ssh_config.algorithms_of(section, n)]
        assert mapped, section
        assert all(n in known for n in mapped)
