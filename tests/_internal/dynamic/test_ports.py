"""Tests for the collector/sandbox port shapes.

The protocols themselves (`Collector`, `SandboxRunner`, `WorkloadRunner`)
have no implementation to test yet — Phase 0/2 will provide the first real
ones. What's tested here is `AttachTarget`, the one concrete type in this
module, and that a structurally-conforming stand-in satisfies `Collector`
for mypy without needing to inherit from it (the point of using `Protocol`
rather than an ABC).
"""

from __future__ import annotations

from collections.abc import Sequence

from cbom_binary_scanner._internal.dynamic.ports import AttachTarget, Collector
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    RuntimeKind,
)


def test_attach_target_defaults_module_hint_to_none() -> None:
    target = AttachTarget(process_id=42, runtime=RuntimeKind.NATIVE)
    assert target.module_hint is None


def test_attach_target_is_immutable() -> None:
    target = AttachTarget(process_id=42, runtime=RuntimeKind.JVM)
    hash(target)  # must not raise


class _NoOpCollector:
    """A minimal structural implementation — never registered as a
    subclass of `Collector`, satisfies the protocol by shape alone."""

    family = CollectorFamily.FRIDA

    def attach(self, target: AttachTarget) -> None:
        del target

    def poll_events(self) -> Sequence[DynamicEvent]:
        return ()

    def detach(self) -> None:
        pass


def test_structural_stand_in_satisfies_the_collector_protocol() -> None:
    collector: Collector = _NoOpCollector()
    collector.attach(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE))
    assert collector.poll_events() == ()
    collector.detach()
