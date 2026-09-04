"""Proves the family-only/specific-algorithm type guard (evidence.py) is
real: running mypy against the deliberately-invalid fixture must fail with
an arg-type error on the FamilyOnlyTier/SpecificAlgorithmTier mismatch.

This file is a *runner* of mypy, not code mypy needs to pass itself in the
usual sense — but it lives under tests/, so the project's own `mypy` gate
does check it, and it must pass strictly like everything else. Only the
fixture it invokes mypy against is excluded from the main gate.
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
