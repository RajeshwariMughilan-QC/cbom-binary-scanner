"""M8: quantum-risk classification and CycloneDX CBOM output (architecture doc §12).

The last pipeline stage: turns `ScanResult.assets` into CycloneDX 1.6 and 1.7
documents plus an internal JSON view.

The internal model is version-independent; only the output adapters know
CycloneDX field names:
- `crypto_registry.py`, `pqc_classifier.py`: name -> quantum-risk classification.
- `ir.py`, `compiler.py`: `ScanResult` -> intermediate representation.
- `cyclonedx_16.py`, `cyclonedx_17.py`: IR -> CycloneDX.
"""

from __future__ import annotations
