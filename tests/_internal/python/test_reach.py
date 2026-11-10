"""Python call-site reachability (python/reach.py, dossier 0027 R3): the rules on small programs.
The measured numbers are in crypto-bench/studies/pyreach (execution truth)."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.python.analyze import analyze_python_file
from cbom_binary_scanner._internal.python.reach import python_reach

SCRIPT = b"""
import hashlib, threading
def used(): return hashlib.sha256(b"x")
def dead(): return hashlib.md5(b"x")
def on_thread(): return hashlib.sha512(b"x")
REGISTRY = {}
def register(fn):
    REGISTRY[fn.__name__] = fn
    return fn
@register
def plugin(): return hashlib.sha224(b"x")
class Keys:
    def make(self): return hashlib.sha384(b"x")
def main():
    used()
    threading.Thread(target=on_thread).start()
    Keys().make()
    REGISTRY["plugin"]()
if __name__ == "__main__":
    main()
"""

LIBRARY = b"""
import hashlib
def public(data): return hashlib.sha256(data)
def _private_unused(): return hashlib.md5(b"x")
"""

DYNAMIC = b"""
import hashlib, sys
def alpha(): return hashlib.sha256(b"a")
def beta(): return hashlib.md5(b"b")
if __name__ == "__main__":
    getattr(sys.modules[__name__], sys.argv[1])()
"""


def _verdicts(source: bytes, name: str) -> dict[str, str]:
    result = analyze_python_file(
        source,
        member=f"{name}.py",
        module="",
        is_package=False,
        bundled=False,
        artifact_path=f"{name}.py",
        containment=(f"{name}.py",),
        next_id=lambda: "e",
    )
    assert result.unit is not None
    callers = {f.caller for r in result.reports for f in r.findings}
    return {c.split(":", 1)[1]: v.state for c, v in python_reach([result.unit], callers).items()}


def test_a_script_reaches_calls_callbacks_decorated_functions_and_methods() -> None:
    v = _verdicts(SCRIPT, "app")
    assert v["used"] == v["on_thread"] == v["plugin"] == v["Keys.make"] == "yes"
    assert v["dead"] == "no"


def test_a_library_module_reaches_its_public_api_only() -> None:
    v = _verdicts(LIBRARY, "lib")
    assert v["public"] == "yes"
    assert v["_private_unused"] == "no"


@pytest.mark.parametrize("name", ["alpha", "beta"])
def test_a_name_chosen_at_run_time_is_unknown_never_no(name: str) -> None:
    assert _verdicts(DYNAMIC, "dyn")[name] == "unknown"
