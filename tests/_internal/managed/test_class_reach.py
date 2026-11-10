"""Class-level reachability for JVM / Android / .NET (managed/class_reach.py, dossier 0027 R4).
Measured against execution in crypto-bench/studies/jvmreach and dotnetreach."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.managed.class_reach import (
    ClassInfo,
    android_entry_classes,
    class_reach,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def _app() -> dict[str, ClassInfo]:
    return {
        "app/Main": ClassInfo(references=frozenset({"app/Used", "java/lang/Object"}), entry=True),
        "app/Used": ClassInfo(references=frozenset({"app/Helper"})),
        "app/Helper": ClassInfo(references=frozenset()),
        "app/Dead": ClassInfo(references=frozenset({"app/Helper"})),
    }


def test_classes_named_by_reached_classes_are_reached_others_are_not() -> None:
    v = class_reach(_app(), ["app/Helper.sha", "app/Dead.md5"])
    assert v["app/Helper.sha"].state == "yes"
    assert v["app/Helper.sha"].basis == "reached: app/Main -> app/Used -> app/Helper"
    assert v["app/Dead.md5"].state == "no"


def test_loading_by_name_in_reached_code_makes_no_path_unknown() -> None:
    classes = _app()
    classes["app/Main"] = ClassInfo(
        references=frozenset({"app/Used"}),
        entry=True,
        opaque=frozenset({"java/lang/Class.forName"}),
    )
    v = class_reach(classes, ["app/Dead.md5"])
    assert v["app/Dead.md5"].state == "unknown"
    assert "java/lang/Class.forName" in v["app/Dead.md5"].basis


def test_a_library_is_rooted_at_its_public_classes() -> None:
    classes = {
        "lib/Api": ClassInfo(references=frozenset({"lib/Helper"}), public=True),
        "lib/Helper": ClassInfo(references=frozenset(), public=False),
        "lib/Orphan": ClassInfo(references=frozenset(), public=False),
    }
    v = class_reach(classes, ["lib/Helper.sha", "lib/Orphan.md5"])
    assert v["lib/Helper.sha"].state == "yes"
    assert v["lib/Orphan.md5"].state == "no"


def test_callers_map_to_their_type_explicitly_for_dotnet_constructors() -> None:
    classes = {"Ns/Main": ClassInfo(references=frozenset({"Ns/Keys"}), entry=True),
               "Ns/Keys": ClassInfo(references=frozenset())}  # fmt: skip
    v = class_reach(classes, ["Ns/Keys..ctor"], owner_of={"Ns/Keys..ctor": "Ns/Keys"})
    assert v["Ns/Keys..ctor"].state == "yes"


def test_manifest_components_are_the_android_roots() -> None:
    """A binary manifest compiled by aapt2 (crypto-bench/studies/jvmreach/out/axml): relative
    (`.MainActivity`), qualified and bare (`Boot`) names resolve against the package."""
    pytest.importorskip("androguard")
    manifest = (FIXTURES / "android" / "reach_manifest.axml").read_bytes()
    assert android_entry_classes(manifest) == {
        "com/example/reach/App",
        "com/example/reach/MainActivity",
        "com/example/reach/SyncService",
        "com/example/reach/Boot",
    }
