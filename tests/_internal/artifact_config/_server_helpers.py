"""Shared fixtures helpers for the server-configuration tests (not itself a test module)."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm

SERVER = Path(__file__).parent.parent.parent / "fixtures" / "artifact_config" / "server"


def tls_by_version(
    findings: tuple[ProtocolConfig | SpecificAlgorithm, ...],
) -> dict[str, ProtocolConfig]:
    """The per-version TLS findings, keyed by version (`1.0`, `1.2`, `SSLv3`, ...)."""
    return {
        f.version: f
        for f in findings
        if isinstance(f, ProtocolConfig) and f.protocol_type == "tls" and f.version
    }


def weaknesses(findings: tuple[ProtocolConfig | SpecificAlgorithm, ...]) -> list[str]:
    return [w for f in findings if isinstance(f, ProtocolConfig) for w in f.weaknesses]
