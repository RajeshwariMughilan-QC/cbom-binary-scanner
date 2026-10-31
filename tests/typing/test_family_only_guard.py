"""Prove the family-only type guard works: mypy must reject the invalid fixture.

The fixture is excluded from the main mypy gate; this runner is not.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "family_only_violation.py"


def test_family_only_tier_passed_to_algorithm_builder_is_a_type_error() -> None:
    result = subprocess.run(  # noqa: S603 -- fixed args, no shell, invoking our own toolchain
        [sys.executable, "-m", "mypy", "--strict", str(FIXTURE)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0, (
        f"expected mypy to reject the fixture, but it passed:\n{result.stdout}"
    )
    assert "arg-type" in result.stdout, (
        f"expected an arg-type error naming the tier mismatch, got:\n{result.stdout}"
    )
