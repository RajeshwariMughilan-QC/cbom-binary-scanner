"""Runs QDrishti's `binary-scan` lens on one file and prints its CycloneDX CBOM to stdout.

Same path as `qdrishti binary-scan` (cli.py): scan_any -> EnhancedCBOMGenerator.
Usage: python qdrishti_binary_run.py <QuantShield checkout> <artifact>
"""
import json
import logging
import sys
import tempfile
from pathlib import Path

repo, artifact = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(repo))
logging.disable(logging.CRITICAL)

from qdrishti.scanner.binary_scan import scan_any            # noqa: E402
from qdrishti.cbom.generator_v2 import EnhancedCBOMGenerator  # noqa: E402

res = scan_any(artifact, project_name=artifact.name)
with tempfile.TemporaryDirectory() as td:
    out = Path(td) / "cbom.json"
    EnhancedCBOMGenerator(res.results, artifact.name, source_path=None).generate(out, format="json")
    sys.stdout.write(out.read_text(encoding="utf-8"))
