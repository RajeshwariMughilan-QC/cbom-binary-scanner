"""Adapter for signsrch tool."""

from pathlib import Path
from typing import List
from .base import Adapter, RawResult
from scorer.matcher import ToolFindingItem
from scorer.vocabulary import Vocabulary


class SignsrchAdapter(Adapter):
    def __init__(self, version: str = "0.2.4"):
        super().__init__(
            name="signsrch",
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
            duration_s=0.1,
        )

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> List[ToolFindingItem]:
        findings: List[ToolFindingItem] = []
        if not raw.stdout or raw.exit_code != 0:
            return findings

        # Line format: offset pattern-title [size]
        for line in raw.stdout.strip().splitlines():
            line_str = line.strip()
            for alg_id in vocab.list_all_ids():
                if alg_id.lower() in line_str.lower():
                    findings.append(
                        ToolFindingItem(
                            algorithm=alg_id,
                            family=vocab.get_family(alg_id),
                            confidence="likely",
                            usage="called",
                            raw_text=line_str,
                        )
                    )
                    break

        return findings
