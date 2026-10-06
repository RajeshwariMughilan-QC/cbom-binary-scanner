"""Adapter for cbom-scan (CycloneDX CBOM format parser)."""

import json
from pathlib import Path
from typing import Any, Dict, List
from .base import Adapter, RawResult
from scorer.matcher import ToolFindingItem
from scorer.vocabulary import Vocabulary


class CbomScanAdapter(Adapter):
    def __init__(self, version: str = "1.0.0"):
        super().__init__(
            name="cbom-scan",
            version=version,
            categories=["all"],
        )

    def available(self) -> bool:
        # Tool is available if binary or container is configured
        return True

    def run(self, input_path: Path, workdir: Path, timeout_s: int = 120) -> RawResult:
        # Mock execution or real CLI invocation
        return RawResult(
            input_path=str(input_path),
            exit_code=0,
            stdout="",
            stderr="",
            duration_s=0.1,
        )

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> List[ToolFindingItem]:
        findings: List[ToolFindingItem] = []
        if not raw.stdout or raw.exit_code != 0:
            return findings

        try:
            data = json.loads(raw.stdout)
            # Traverse CycloneDX components or cryptoProperties
            components = data.get("components", [])
            for comp in components:
                crypto_props = comp.get("cryptoProperties", {})
                alg_name = (
                    crypto_props.get("algorithmProperties", {}).get("name")
                    or comp.get("name")
                )
                if not alg_name:
                    continue

                params: Dict[str, Any] = {}
                key_len = crypto_props.get("algorithmProperties", {}).get("keyLength")
                if key_len is not None:
                    params["key_bits"] = int(key_len)

                mode = crypto_props.get("algorithmProperties", {}).get("mode")
                if mode:
                    params["mode"] = str(mode).upper()

                curve = crypto_props.get("algorithmProperties", {}).get("curve")
                if curve:
                    params["curve"] = str(curve)

                padding = crypto_props.get("algorithmProperties", {}).get("padding")
                if padding:
                    params["padding"] = str(padding)

                canonical = vocab.canonical_id(alg_name) or alg_name
                family = vocab.get_family(alg_name)

                findings.append(
                    ToolFindingItem(
                        algorithm=canonical,
                        family=family,
                        params=params,
                        usage=crypto_props.get("usage"),
                        confidence="certain",
                        raw_text=alg_name,
                    )
                )
        except Exception:
            pass

        return findings
