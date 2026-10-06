"""Base adapter interface and data transfer objects (§9)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from scorer.matcher import ToolFindingItem
from scorer.vocabulary import Vocabulary


@dataclass
class RawResult:
    input_path: str
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    error: Optional[str] = None
    timeout: bool = False


class Adapter(ABC):
    name: str
    version: str
    categories: List[str]

    def __init__(self, name: str, version: str, categories: List[str]):
        self.name = name
        self.version = version
        self.categories = categories

    @abstractmethod
    def available(self) -> bool:
        """Check if the tool executable or docker image is available on system."""
        pass

    @abstractmethod
    def run(
        self, input_path: Path, workdir: Path, timeout_s: int = 120
    ) -> RawResult:
        """Execute the tool against a target input file."""
        pass

    @abstractmethod
    def normalise(
        self, raw: RawResult, vocab: Vocabulary
    ) -> List[ToolFindingItem]:
        """Normalise raw tool output into canonical vocabulary findings."""
        pass
