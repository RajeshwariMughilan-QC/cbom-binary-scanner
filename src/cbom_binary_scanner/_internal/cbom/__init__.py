"""M8 — the PQC Risk Classifier and CycloneDX CBOM Emitter (architecture doc
§12): "Turn correlated findings into a standards-compliant CBOM with
quantum-risk classification." The last stage of the pipeline — everything
before this produces `ScanResult.assets`; this package turns those into an
actual, spec-conformant CycloneDX document plus a version-independent
internal representation.

**Version independence, by direct architectural instruction**: "CycloneDX
1.7 deprecated and restructured several cryptography fields that existed in
1.6. Rather than tying our internal data model to any one version, we keep
it independent and put a thin, replaceable adapter at the output boundary."
Concretely: `crypto_registry.py` (name -> quantum-risk classification) and
`pqc_classifier.py` (the public classification API) are pure and
version-agnostic; `ir.py`/`compiler.py` build a version-independent
intermediate representation from a `ScanResult`; `cyclonedx_16.py`/
`cyclonedx_17.py` are the only two places that know an actual CycloneDX
field name.

**Scope, stated honestly**: `CryptographicAsset.hypothesis` is always
`AlgorithmFamily | SpecificAlgorithm` today — no upstream module produces
certificate/protocol/related-crypto-material claims (that's M4, not yet
built). This package therefore emits CycloneDX `assetType: "algorithm"`
uniformly; the other three asset types become real once M4 exists.
"""

from __future__ import annotations
