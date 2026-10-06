"""Adapter for Mandiant capa (reverse engineering capabilities detector)."""

import json
from pathlib import Path
from typing import Any, Dict, List
from .base import Adapter, RawResult
from scorer.matcher import ToolFindingItem
from scorer.vocabulary import Vocabulary


class CapaAdapter(Adapter):
    def __init__(self, version: str = "7.0.1"):
        super().__init__(
            name="capa",
            version=version,
            categories=["native-constants", "native-api"],
        )

    def available(self) -> bool:
        return True

    def run(self, input_path: Path, workdir: Path, timeout_s: int = 120) -> RawResult:
        return RawResult(
            input_path=str(input_path),
            exit_code=0,
            stdout="",
            stderr="",
            duration_s=0.5,
        )

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> List[ToolFindingItem]:
        findings: List[ToolFindingItem] = []
        if not raw.stdout or raw.exit_code != 0:
            return findings

        try:
            data = json.loads(raw.stdout)
            rules = data.get("rules", {})
            for rule_name, rule_data in rules.items():
                meta = rule_data.get("meta", {})
                rule_scope = meta.get("scope", "")
                rule_desc = meta.get("name", rule_name)

                # Look for crypto keywords in rule names and descriptions
                # e.g., "encrypt data using AES via WinCrypt", "hash data using SHA256"
                matched_id = None
                for alg_id in vocab.list_all_ids():
                    if alg_id.lower() in rule_desc.lower():
                        matched_id = alg_id
                        break

                if not matched_id:
                    # Check aliases
                    for norm_alias, alg_id in vocab.alias_to_id.items():
                        if len(norm_alias) >= 3 and norm_alias in rule_desc.lower():
                            matched_id = alg_id
                            break

                if matched_id:
                    family = vocab.get_family(matched_id)
                    findings.append(
                        ToolFindingItem(
                            algorithm=matched_id,
                            family=family,
                            usage="called",
                            confidence="likely",
                            raw_text=rule_desc,
                        )
                    )
        except Exception:
            pass

        return findings
