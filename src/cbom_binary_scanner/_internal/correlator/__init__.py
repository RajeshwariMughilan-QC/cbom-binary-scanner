"""M7: evidence correlator (architecture doc §11; ADR 0005).

Turns the flat evidence and coverage records from M2, M3 and X1 into
`CryptographicAsset`s: one per algorithm, with all its occurrences,
corroborated confidence and links to composite parts.

Rules:
- 2 + 5, collapse and escalate: `collapse.py`.
- 6, decompose composites: `decompose.py`.
- 4, JVM-native cross references: `link.py`.
- 1, constrain by library version (M5): `constrain.py`; downgrades, never removes.
- 7, do not over-specify: enforced by `evidence.py`'s tier types.
- 3, contradiction: `contradict.py`, narrow form using `java.security`
  disabled-algorithm lists (ADR 0008). The broader form needs N5, which
  does not exist yet.
"""

from __future__ import annotations
