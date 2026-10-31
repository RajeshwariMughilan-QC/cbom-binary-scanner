"""Tests for the port types: `AttachTarget`, and structural conformance to `Collector`."""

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
    """Minimal `Collector` by shape only (no inheritance)."""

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
