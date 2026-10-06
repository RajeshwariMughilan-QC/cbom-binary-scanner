"""Vocabulary management and alias resolution for cryptography detection."""

from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml


class Vocabulary:
    def __init__(
        self,
        algorithms_path: Optional[Path] = None,
        categories_path: Optional[Path] = None,
    ):
        base_dir = Path(__file__).resolve().parent.parent / "vocabulary"
        self.algorithms_path = algorithms_path or (base_dir / "algorithms.yaml")
        self.categories_path = categories_path or (base_dir / "categories.yaml")

        self.algorithms: Dict[str, Dict[str, Any]] = {}
        self.alias_to_id: Dict[str, str] = {}
        self.categories: Dict[str, Dict[str, Any]] = {}

        self._load()

    def _normalize(self, text: str) -> str:
        """Normalize string for lookup: lowercase and stripped."""
        return text.strip().lower()

    def _load(self) -> None:
        if self.algorithms_path.exists():
            with open(self.algorithms_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
                for item in data.get("algorithms", []):
                    alg_id = item["id"]
                    self.algorithms[alg_id] = item

                    # Map canonical ID
                    self.alias_to_id[self._normalize(alg_id)] = alg_id

                    # Map aliases
                    for alias in item.get("aliases", []):
                        self.alias_to_id[self._normalize(alias)] = alg_id

        if self.categories_path.exists():
            with open(self.categories_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
                for item in data.get("categories", []):
                    cat_id = item["id"]
                    self.categories[cat_id] = item

    def get_algorithm(self, name_or_alias: str) -> Optional[Dict[str, Any]]:
        """Retrieve canonical algorithm dictionary by exact or alias name."""
        if not name_or_alias:
            return None
        norm = self._normalize(name_or_alias)
        canonical_id = self.alias_to_id.get(norm)
        if canonical_id:
            return self.algorithms.get(canonical_id)
        return None

    def canonical_id(self, name_or_alias: str) -> Optional[str]:
        """Resolve a name or alias to its canonical algorithm ID."""
        alg = self.get_algorithm(name_or_alias)
        return alg["id"] if alg else None

    def get_family(self, name_or_alias: str) -> Optional[str]:
        """Resolve a name or alias to its canonical algorithm family."""
        alg = self.get_algorithm(name_or_alias)
        return alg["family"] if alg else None

    def is_category_valid(self, category_id: str) -> bool:
        """Check if category ID exists in vocabulary."""
        return category_id in self.categories or category_id == "all"

    def list_all_ids(self) -> List[str]:
        """List all canonical algorithm IDs."""
        return list(self.algorithms.keys())

    def list_all_categories(self) -> List[str]:
        """List all defined category IDs."""
        return list(self.categories.keys())
