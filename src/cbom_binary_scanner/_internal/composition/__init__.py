"""M5 (Software Composition Analysis) — identify which third-party crypto
library and version is present in a scanned artifact, then map that to which
algorithms it implements. See docs/composition-fingerprinting.md and
docs/decisions/0007-composition-fingerprinting-scope.md for the design and
scope rationale."""

from __future__ import annotations
