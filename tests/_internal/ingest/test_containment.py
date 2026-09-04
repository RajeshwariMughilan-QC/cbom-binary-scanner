from __future__ import annotations

from cbom_binary_scanner._internal.ingest.containment import ContainmentChain


def test_root_chain_renders_as_bare_name() -> None:
    chain = ContainmentChain.root("app.jar")
    assert chain.render() == "app.jar"
    assert chain.depth == 0
    assert chain.as_tuple() == ("app.jar",)


def test_descend_appends_and_renders_with_bang_slash_separator() -> None:
    chain = (
        ContainmentChain.root("app.jar")
        .descend("BOOT-INF/lib/bcprov.jar")
        .descend("org/bc/AESEngine.class")
    )
    assert chain.render() == "app.jar!/BOOT-INF/lib/bcprov.jar!/org/bc/AESEngine.class"
    assert chain.depth == 2
    assert str(chain) == chain.render()


def test_as_tuple_matches_evidence_record_containment_chain_shape() -> None:
    chain = ContainmentChain.root("image:layer3").descend("opt/app/service.jar")
    assert chain.as_tuple() == ("image:layer3", "opt/app/service.jar")


def test_descend_does_not_mutate_the_original_chain() -> None:
    root = ContainmentChain.root("app.jar")
    child = root.descend("Foo.class")
    assert root.depth == 0
    assert child.depth == 1
