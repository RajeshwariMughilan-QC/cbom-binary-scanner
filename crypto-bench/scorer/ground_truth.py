"""Ground truth data structure, loading, and schema validation."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
import jsonschema


@dataclass
class Finding:
    algorithm: str
    family: str
    usage: str
    confidence: str
    evidence: str
    category: str
    params: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return cls(
            algorithm=d["algorithm"],
            family=d["family"],
            usage=d["usage"],
            confidence=d["confidence"],
            evidence=d["evidence"],
            category=d["category"],
            params=d.get("params", {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "algorithm": self.algorithm,
            "family": self.family,
            "usage": self.usage,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "category": self.category,
        }
        if self.params:
            res["params"] = self.params
        return res


@dataclass
class GroundTruthRecord:
    input_id: str
    sha256: str
    type: str
    split: str
    libraries: List[Dict[str, str]]
    derivation: str
    findings: List[Finding]
    must_not_report: List[str]
    arch: Optional[str] = None
    stripped: Optional[bool] = None
    protocols: List[Dict[str, str]] = field(default_factory=list)
    weaknesses: List[Dict[str, str]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "GroundTruthRecord":
        return cls(
            input_id=d["input_id"],
            sha256=d["sha256"],
            type=d["type"],
            split=d["split"],
            libraries=d.get("libraries", []),
            derivation=d["derivation"],
            findings=[Finding.from_dict(f) for f in d.get("findings", [])],
            must_not_report=d.get("must_not_report", []),
            arch=d.get("arch"),
            stripped=d.get("stripped"),
            protocols=d.get("protocols", []),
            weaknesses=d.get("weaknesses", []),
        )

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "input_id": self.input_id,
            "sha256": self.sha256,
            "type": self.type,
            "split": self.split,
            "libraries": self.libraries,
            "derivation": self.derivation,
            "findings": [f.to_dict() for f in self.findings],
            "must_not_report": self.must_not_report,
        }
        if self.arch is not None:
            d["arch"] = self.arch
        if self.stripped is not None:
            d["stripped"] = self.stripped
        if self.protocols:
            d["protocols"] = self.protocols
        if self.weaknesses:
            d["weaknesses"] = self.weaknesses
        return d


def get_default_schema_path() -> Path:
    return Path(__file__).resolve().parent.parent / "ground_truth" / "schema.json"


def validate_ground_truth(
    data: Dict[str, Any], schema_path: Optional[Path] = None
) -> List[str]:
    """Validate ground truth JSON against schema. Returns list of error messages (empty if valid)."""
    path = schema_path or get_default_schema_path()
    with open(path, "r", encoding="utf-8") as f:
        schema = json.load(f)

    validator = jsonschema.Draft202012Validator(schema)
    errors = []
    for err in sorted(validator.iter_errors(data), key=lambda e: e.path):
        loc = " -> ".join([str(p) for p in err.path]) if err.path else "root"
        errors.append(f"[{loc}] {err.message}")
    return errors


def load_ground_truth(
    file_path: Path, schema_path: Optional[Path] = None
) -> GroundTruthRecord:
    """Load and validate ground truth file."""
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    errors = validate_ground_truth(data, schema_path=schema_path)
    if errors:
        raise ValueError(
            f"Ground truth validation failed for {file_path.name}:\n"
            + "\n".join(errors)
        )

    return GroundTruthRecord.from_dict(data)
