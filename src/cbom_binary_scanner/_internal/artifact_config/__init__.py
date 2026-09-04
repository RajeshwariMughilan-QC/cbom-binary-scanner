"""M4 — Artifact and Configuration Scanner: X.509 certificates, PKCS12/JKS
keystores and standalone PEM keys (Stage 1), crypto policy files
(`java.security`, OpenSSL config — Stage 2), and Android/Spring app-config
surfaces that select algorithms (Stage 3). See
docs/artifact-config-scanner.md and docs/decisions/0008-artifact-config-
scanner-scope.md for the design and scope rationale.
"""

from __future__ import annotations
