"""A GODEBUG setting counts only if the code it governs is linked (dossier 0003 addendum).

`go build` stamps settings from `go.mod` regardless; a program with
`tls3des=1` but no handshake code has no 3DES.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm
from cbom_binary_scanner._internal.native.go_pclntab import GoNames, GoNameSource
from cbom_binary_scanner._internal.pipeline import _promote_go_build_info

from .test_go_buildinfo import _build

_SETTINGS = "build\tDefaultGODEBUG=tls3des=1,tls10server=1,x509negativeserial=1"


def _promote(functions: tuple[str, ...] | None) -> tuple[set[str], set[str], str]:
    names = (
        None
        if functions is None
        else GoNames(functions=functions, function_source=GoNameSource.PCLNTAB)
    )
    evidence, coverage, _ = _promote_go_build_info(
        _build(module_lines=(_SETTINGS,)), names, "app", (), [0]
    )
    algorithms = {
        e.hypothesis.name for e in evidence if isinstance(e.hypothesis, SpecificAlgorithm)
    }
    versions = {
        e.hypothesis.version or "" for e in evidence if isinstance(e.hypothesis, ProtocolConfig)
    }
    return algorithms, versions, " ".join(c.detail or "" for c in coverage)


def test_a_setting_whose_code_is_linked_is_evidence() -> None:
    algorithms, versions, _ = _promote(
        ("crypto/tls.cipher3DES", "crypto/tls.(*Conn).readClientHello", "main.main")
    )

    assert "3des" in algorithms
    assert "1.0" in versions


def test_a_setting_whose_code_is_not_linked_is_only_a_note() -> None:
    algorithms, versions, detail = _promote(("crypto/tls.(*Config).Clone", "main.main"))

    assert "3des" not in algorithms
    assert "1.0" not in versions
    # Still recorded: the build's policy is a fact, just not an inventory one.
    assert "tls3des=1" in detail
    assert "governed code not linked" in detail


def test_unreadable_names_cannot_confirm_a_setting() -> None:
    algorithms, _, detail = _promote(None)

    assert "3des" not in algorithms
    assert "tls3des=1" in detail


def test_a_note_only_setting_is_listed_without_a_linkage_claim() -> None:
    """`x509negativeserial` is listed with no linkage claim (it never becomes an asset)."""
    _, _, detail = _promote(("main.main",))

    assert "x509negativeserial=1 (certificates with negative serial numbers accepted)" in detail
