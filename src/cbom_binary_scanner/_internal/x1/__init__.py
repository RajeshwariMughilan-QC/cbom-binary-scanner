"""X1: crypto knowledge base and signature compiler (Phase 4).

Profiles are Python data, not YAML: an expression like `2**255 - 19` stays
code instead of a string that would need `eval()` (see docs/x1-knowledge-base.md).
"""

from __future__ import annotations
