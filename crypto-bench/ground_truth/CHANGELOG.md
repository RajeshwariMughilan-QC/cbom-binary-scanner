# Ground Truth Changelog

This changelog records all updates, additions, or adjustments made to ground-truth records.
In adherence to **§2 Rule 1**: Ground truth is derived exclusively from source code, build recipes, and system specifications. No automated scanner findings are ever incorporated without independent verification against source code.

## Initial Baseline (Milestone 1)
- Initial canonical ground-truth records generated directly from source generators across native ELF, small apps, Windows PE, Go, Rust, JVM, configuration files, certificates, and negative/decoy samples.
- All entries validated against `ground_truth/schema.json` and canonical vocabulary in `vocabulary/algorithms.yaml`.
