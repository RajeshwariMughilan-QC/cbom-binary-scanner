"""M4: artifact and configuration scanner.

- Stage 1: X.509 certificates, PKCS12/JKS keystores, standalone PEM keys.
- Stage 2: crypto policy files (`java.security`, OpenSSL config).
- Stage 3: Android and Spring app configs that select algorithms.

Design: docs/artifact-config-scanner.md, docs/decisions/0008-artifact-config-scanner-scope.md.
"""

from __future__ import annotations
