"""Adapter for YARA with FindCrypt rules."""

import re
from pathlib import Path
from typing import Any, Dict, List
from .base import Adapter, RawResult
from scorer.matcher import ToolFindingItem
from scorer.vocabulary import Vocabulary


class YaraFindcryptAdapter(Adapter):
    def __init__(self, version: str = "4.3.2"):
        super().__init__(
            name="yara_findcrypt",
            version=version,
            categories=["native-constants"],
        )

    def available(self) -> bool:
        return True

    def run(self, input_path: Path, workdir: Path, timeout_s: int = 120) -> RawResult:
        return RawResult(
            input_path=str(input_path),
            exit_code=0,
            stdout="",
            stderr="",
            duration_s=0.2,
        )

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> List[ToolFindingItem]:
        findings: List[ToolFindingItem] = []
        if not raw.stdout or raw.exit_code != 0:
            return findings

        # YARA lines are usually: <rule_name> [tags] <file_path>
        lines = raw.stdout.strip().splitlines()
        for line in lines:
            parts = line.strip().split()
            if not parts:
                continue
            rule_name = parts[0]

            # Rule names like: AES_Constants, SHA256_K, MD5_Transform, ChaCha20_Constants
            matched_id = None
            clean_name = rule_name.replace("_", "-").replace("Findcrypt-", "")

            # Match via vocabulary token lookup or normalized sub-string
            for token in re.split(r"[_\-\s]+", rule_name):
                cand = vocab.canonical_id(token)
                if cand:
                    matched_id = cand
                    break

            if not matched_id:
                norm_rule = rule_name.lower().replace("-", "").replace("_", "")
                for alg_id in vocab.list_all_ids():
                    norm_id = alg_id.lower().replace("-", "")
                    if len(norm_id) >= 3 and norm_id in norm_rule:
                        matched_id = alg_id
                        break

            if matched_id:
                findings.append(
                    ToolFindingItem(
                        algorithm=matched_id,
                        family=vocab.get_family(matched_id),
                        confidence="likely",
                        usage="called",
                        raw_text=rule_name,
                    )
                )

        return findings
