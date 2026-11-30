#!/bin/bash
# Pack what a remote server needs to run ONLY the bin-analyzer half of the benchmark (README "Running on a server").
#   bash tools/pack_for_server.sh /e/crypto-bench-server.tar
# Contains: runner, scorer, our adapter, vocabulary, answer keys, manifest, test inputs.
# Left out on purpose: QDrishti's adapter files (nothing of QDrishti leaves this machine), results, reports, build
# leftovers, generators, the real-world evidence folders, tests.
set -euo pipefail
OUT=${1:-/e/crypto-bench-server.tar}
cd "$(dirname "$0")/.."
tar -cf "$OUT" \
  --exclude='__pycache__' --exclude='adapters/qdrishti_binary.py' --exclude='adapters/qdrishti_binary_run.py' \
  runner.py benchmark.py pyproject.toml manifest.json \
  adapters scorer vocabulary ground_truth inputs
echo "wrote $OUT ($(du -h "$OUT" | cut -f1)); QDrishti files inside: $(tar -tf "$OUT" | grep -ci qdrishti_binary || true)"
