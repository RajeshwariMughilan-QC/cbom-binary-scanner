"""Phase F1 gate: the Frida collector's whole lifecycle, on any OS.

Unlike `test_ebpf_native.py`, this file has no platform skip. That is the
point of the injected session factory: attach failure, message handling,
redaction rejection, bounded queueing and detach ordering are all properties
of this collector rather than of Linux, and a bug in any of them would be
equally wrong on every platform. Only the real-`frida` test at the bottom is
gated, and on the package being installed rather than on the OS.

The fakes here are deliberately *hostile* in places — an agent that sends a
binary blob, a key-shaped field, a malformed operation — because that is what
`redact.py`'s docstring means by "a Frida script is untrusted input in exactly
the sense a parsed file is". A collector that only ever sees well-formed
messages from its own agent has not been tested against the threat the
boundary exists for.
"""

from __future__ import annotations

import importlib.util
import threading
from collections.abc import Callable

import pytest

from cbom_binary_scanner._internal.dynamic.collectors.frida_native import (
    FridaNativeCollector,
    SessionFactory,
    SessionHandle,
    build_collector,
    supported_hook_count,
)
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget, CollectorAttachError
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    Operation,
    RuntimeKind,
)

_TARGET = AttachTarget(process_id=4321, runtime=RuntimeKind.NATIVE)


class _FakeScript:
    def __init__(self, source: str) -> None:
        self.source = source
        self.loaded = False
        self.unloaded = False
        self._callback: Callable[..., None] | None = None

    def on(self, signal: str, callback: Callable[..., None]) -> None:
        assert signal == "message"
        self._callback = callback

    def load(self) -> None:
        self.loaded = True

    def unload(self) -> None:
        self.unloaded = True

    def emit(self, payload: object, data: object = None) -> None:
        """Deliver a message the way Frida does — `{'type': 'send', 'payload': ...}`."""
        assert self._callback is not None
        self._callback({"type": "send", "payload": payload}, data)

    def emit_raw(self, message: object, data: object = None) -> None:
        assert self._callback is not None
        self._callback(message, data)


class _FakeSession:
    def __init__(self) -> None:
        self.script: _FakeScript | None = None
        self.detached = False

    def create_script(self, source: str) -> _FakeScript:
        self.script = _FakeScript(source)
        return self.script

    def detach(self) -> None:
        self.detached = True


def _factory(session: _FakeSession) -> SessionFactory:
    """A `SessionFactory` returning a fixed fake.

    A named function rather than a lambda because the factory now takes a
    device id as well as a pid, and a lambda with a defaulted parameter is
    not inferable — `mypy --strict` rejects it at every call site.
    """

    def make(_process_id: int, _device_id: str | None = None) -> SessionHandle:
        return session

    return make


def _attached() -> tuple[FridaNativeCollector, _FakeSession]:
    session = _FakeSession()
    collector = FridaNativeCollector(session_factory=_factory(session))
    collector.attach(_TARGET)
    return collector, session


def _observation(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "kind": "observation",
        "operation": "key-generation",
        "algorithm": "rsaEncryption",
        "parameters": {"key_size_bits": 2048},
        "location": {"function": "EVP_PKEY_keygen", "module_path": "/usr/lib/libcrypto.so.3"},
    }
    payload.update(overrides)
    return payload


# -- attach ------------------------------------------------------------------


def test_attach_loads_the_generated_agent_into_the_target() -> None:
    collector, session = _attached()
    assert session.script is not None
    assert session.script.loaded
    # The agent is rendered from the knowledge base, not hand-written here.
    assert "EVP_PKEY_keygen" in session.script.source
    assert "OBJ_nid2sn" in session.script.source
    collector.detach()


def test_the_collector_reports_the_frida_family() -> None:
    assert FridaNativeCollector.family is CollectorFamily.FRIDA


def test_a_failed_attach_raises_the_shared_collector_error() -> None:
    """The orchestrator turns `CollectorAttachError` into
    `DYNAMIC_ATTACH_FAILED` without knowing which collector raised it, so a
    frida-specific exception type must never escape."""

    def refuse(_pid: int, _device: str | None = None) -> _FakeSession:
        msg = "unable to find process with pid 4321"
        raise RuntimeError(msg)

    collector = FridaNativeCollector(session_factory=refuse)
    with pytest.raises(CollectorAttachError, match="4321"):
        collector.attach(_TARGET)


def test_a_failed_script_load_detaches_the_session_it_opened() -> None:
    """A session left open on a target the collector cannot instrument would
    hold a ptrace attachment for the life of the run."""

    class _BadSession(_FakeSession):
        def create_script(self, source: str) -> _FakeScript:
            msg = "script compilation failed"
            raise RuntimeError(msg)

    session = _BadSession()
    collector = FridaNativeCollector(session_factory=_factory(session))
    with pytest.raises(CollectorAttachError, match="could not load the agent"):
        collector.attach(_TARGET)
    assert session.detached


def test_polling_before_attach_yields_nothing_rather_than_raising() -> None:
    assert FridaNativeCollector(session_factory=_factory(_FakeSession())).poll_events() == ()


# -- observations ------------------------------------------------------------


def test_an_observation_becomes_a_dynamic_event() -> None:
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation())

    (event,) = collector.poll_events()
    assert event.operation is Operation.KEY_GENERATION
    assert event.algorithm == "rsaEncryption"
    assert event.collector is CollectorFamily.FRIDA
    assert event.process_id == 4321
    assert event.parameters.key_size_bits == 2048
    assert event.location.function == "EVP_PKEY_keygen"
    assert event.location.module_path == "/usr/lib/libcrypto.so.3"


def test_the_workload_identity_a_collector_cannot_know_is_left_blank() -> None:
    """`DefaultWorkloadRunner` stamps these. A collector that invented them
    would produce events attributed to the wrong artifact."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation())

    (event,) = collector.poll_events()
    assert event.artifact_sha256 == ""
    assert event.workload_id == ""


def test_negotiated_tls_parameters_survive_into_the_event() -> None:
    """The capability this collector exists for: eCapture's keylog mode
    reports the version and never the suite."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(
        _observation(
            operation="tls-handshake",
            algorithm=None,
            parameters={"tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384"},
        )
    )

    (event,) = collector.poll_events()
    assert event.parameters.tls_version == "TLSv1.3"
    assert event.parameters.cipher_suite == "TLS_AES_256_GCM_SHA384"


def test_draining_is_destructive_so_the_runner_never_double_counts() -> None:
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation())

    assert len(collector.poll_events()) == 1
    assert collector.poll_events() == ()


def test_hook_coverage_distinguishes_an_absent_symbol_from_an_uncalled_one() -> None:
    """A client that links libcrypto but not libssl has no
    `SSL_do_handshake`. That is a coverage fact, and losing it would make the
    binary indistinguishable from one that never performed a handshake."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit({"kind": "hook-installed", "symbol": "EVP_PKEY_keygen"})
    session.script.emit({"kind": "hook-missing", "symbol": "SSL_do_handshake"})
    session.script.emit({"kind": "hook-failed", "symbol": "EVP_PKEY_derive"})
    session.script.emit({"kind": "agent-ready", "hooks": 17})

    assert collector.hooks_installed == ("EVP_PKEY_keygen",)
    assert collector.hooks_missing == ("SSL_do_handshake",)
    # A failed install is a bug in the agent, not a fact about the target;
    # conflating the two hid a real Frida-17 API break during the first live
    # run, where every hook reported "missing".
    assert collector.hooks_failed == ("EVP_PKEY_derive",)
    assert collector.poll_events() == ()
    assert collector.rejected_message_count == 0


# -- the redaction boundary --------------------------------------------------


def test_a_key_shaped_field_is_rejected_and_never_becomes_an_event() -> None:
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation(parameters={"key_size_bits": 2048, "private_key": "abc"}))

    assert collector.poll_events() == ()
    assert collector.rejected_message_count == 1


def test_a_binary_payload_is_refused_outright() -> None:
    """Frida's `data` block is the one shape that could carry key material
    past a field-name check, so it is refused without being inspected."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation(), data=b"\x00\x01\x02")

    assert collector.poll_events() == ()
    assert collector.rejected_message_count == 1


def test_an_overlong_value_is_rejected_by_the_length_cap() -> None:
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation(algorithm="A" * 500))

    assert collector.poll_events() == ()
    assert collector.rejected_message_count == 1


@pytest.mark.parametrize(
    "message",
    [
        "not a dict",
        {"type": "error", "description": "ReferenceError: x is not defined"},
        {"type": "send", "payload": "not a dict"},
        {"type": "send"},
    ],
)
def test_a_malformed_message_is_counted_not_raised(message: object) -> None:
    """`_on_message` runs on a Frida-owned thread; raising there kills the
    agent and costs the run every later event."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit_raw(message)

    assert collector.poll_events() == ()
    assert collector.rejected_message_count == 1


def test_an_unknown_operation_is_refused_rather_than_defaulted() -> None:
    """The agent only sends values rendered from `hooks.OPERATION_BY_HOOK`.
    Anything else means the two sides have drifted, which must be visible."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation(operation="teleport"))

    assert collector.poll_events() == ()
    assert collector.rejected_message_count == 1


def test_an_unknown_message_kind_is_counted() -> None:
    collector, session = _attached()
    assert session.script is not None
    session.script.emit({"kind": "exfiltrate", "symbol": "EVP_PKEY_keygen"})

    assert collector.rejected_message_count == 1


def test_a_boolean_key_size_does_not_become_the_integer_one() -> None:
    """`bool` is an `int` in Python, so a JSON `true` would otherwise be
    reported as a 1-bit key."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(_observation(parameters={"key_size_bits": True}))

    (event,) = collector.poll_events()
    assert event.parameters.key_size_bits is None


# -- bounded queueing --------------------------------------------------------


def test_events_beyond_capacity_are_dropped_and_counted() -> None:
    """Same honesty contract as `runner.py`'s dedup index: a cap without a
    count is a silent failure."""
    session = _FakeSession()
    collector = FridaNativeCollector(session_factory=_factory(session), capacity=2)
    collector.attach(_TARGET)
    assert session.script is not None
    for _ in range(5):
        session.script.emit(_observation())

    assert len(collector.poll_events()) == 2
    assert collector.dropped_event_count == 3


def test_messages_arriving_on_another_thread_are_not_lost() -> None:
    """`on('message')` fires on a Frida-owned thread while `poll_events` runs
    on the orchestrator's. Without the collector's own lock, a drain
    concurrent with a delivery can lose events."""
    session = _FakeSession()
    collector = FridaNativeCollector(session_factory=_factory(session), capacity=4096)
    collector.attach(_TARGET)
    assert session.script is not None
    script = session.script

    total = 400
    barrier = threading.Barrier(2)

    def produce() -> None:
        barrier.wait()
        for _ in range(total):
            script.emit(_observation())

    drained: list[int] = []

    def consume() -> None:
        barrier.wait()
        for _ in range(total):
            drained.append(len(collector.poll_events()))

    producer = threading.Thread(target=produce)
    consumer = threading.Thread(target=consume)
    producer.start()
    consumer.start()
    producer.join()
    consumer.join()

    assert sum(drained) + len(collector.poll_events()) == total
    assert collector.dropped_event_count == 0


# -- detach ------------------------------------------------------------------


def test_detach_unloads_the_script_then_detaches_the_session() -> None:
    collector, session = _attached()
    collector.detach()

    assert session.script is not None
    assert session.script.unloaded
    assert session.detached


def test_detach_is_safe_after_a_failed_attach() -> None:
    """`ports.Collector.detach` is called unconditionally during cleanup."""

    def refuse(_pid: int, _device: str | None = None) -> _FakeSession:
        msg = "no such process"
        raise RuntimeError(msg)

    collector = FridaNativeCollector(session_factory=refuse)
    with pytest.raises(CollectorAttachError):
        collector.attach(_TARGET)
    collector.detach()  # must not raise


def test_detach_survives_a_target_that_already_exited() -> None:
    """The common case: unloading a script from a dead process raises, and
    detaching afterwards is still both necessary and safe."""

    class _DeadTargetScript(_FakeScript):
        def unload(self) -> None:
            msg = "script is destroyed"
            raise RuntimeError(msg)

    class _DeadTargetSession(_FakeSession):
        def create_script(self, source: str) -> _FakeScript:
            self.script = _DeadTargetScript(source)
            return self.script

    session = _DeadTargetSession()
    collector = FridaNativeCollector(session_factory=_factory(session))
    collector.attach(_TARGET)
    collector.detach()  # must not raise

    assert session.detached


def test_detach_is_idempotent() -> None:
    collector, _session = _attached()
    collector.detach()
    collector.detach()


# -- registry seam -----------------------------------------------------------


def test_build_collector_produces_a_usable_collector() -> None:
    assert build_collector(session_factory=_factory(_FakeSession())).family is (
        CollectorFamily.FRIDA
    )


def test_the_agent_installs_a_non_trivial_number_of_probes() -> None:
    """Guards the failure where the hook table filters down to nothing and
    the collector attaches successfully while instrumenting zero functions —
    a run that would report clean coverage and observe nothing."""
    assert supported_hook_count() >= 10


# -- against a real frida ----------------------------------------------------


@pytest.mark.skipif(
    importlib.util.find_spec("frida") is None,
    reason="requires the optional 'frida' package (pip install cbom-binary-scanner[dynamic])",
)
def test_the_real_factory_reports_a_missing_process_as_an_attach_error() -> None:
    """Exercises the real `frida.attach` path without needing a live target:
    a pid that cannot exist must surface as `CollectorAttachError`, not as a
    frida-specific exception the orchestrator would not catch."""
    collector = FridaNativeCollector()
    with pytest.raises(CollectorAttachError):
        collector.attach(AttachTarget(process_id=0x7FFFFFFF, runtime=RuntimeKind.NATIVE))


# -- probes and late loading (phase F2) --------------------------------------


def test_probe_installation_is_tracked_separately_from_hooks() -> None:
    """A missing probe costs algorithm *names* on operations that are still
    observed; a missing hook costs the observation itself. Two different
    coverage stories, so two different records."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit({"kind": "probe-installed", "symbol": "BCryptOpenAlgorithmProvider"})
    session.script.emit({"kind": "probe-missing", "symbol": "BCryptCreateHash"})
    session.script.emit({"kind": "probe-failed", "symbol": "BCryptGenerateKeyPair"})

    assert collector.probes_installed == ("BCryptOpenAlgorithmProvider",)
    assert collector.probes_missing == ("BCryptCreateHash", "BCryptGenerateKeyPair")
    assert collector.hooks_missing == ()
    assert collector.rejected_message_count == 0


def test_a_symbol_reported_missing_then_installed_is_not_left_missing() -> None:
    """The ordinary case for a plugin host or a lazily-imported extension:
    the library carrying the symbol loads after attach, the agent retries on
    module load, and the symbol installs. Leaving it in `hooks_missing`
    would report a gap that closed."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit({"kind": "hook-missing", "symbol": "SSL_do_handshake"})
    # Bound to locals rather than re-reading the property: an equality
    # assertion on the same expression narrows its type, and the second
    # check would then read as statically unreachable.
    before = collector.hooks_missing
    assert before == ("SSL_do_handshake",)

    session.script.emit({"kind": "hook-installed", "symbol": "SSL_do_handshake"})

    after = collector.hooks_missing
    assert after == ()
    assert collector.hooks_installed == ("SSL_do_handshake",)


def test_a_handle_the_agent_could_not_name_yields_an_event_without_an_algorithm() -> None:
    """Measured on a real PowerShell target: .NET caches CNG providers, so a
    provider opened before attach leaves later operations unnameable. The
    operation is still a genuine observation and is kept; the algorithm is
    absent rather than guessed."""
    collector, session = _attached()
    assert session.script is not None
    session.script.emit(
        _observation(operation="encrypt", algorithm=None, location={"function": "BCryptEncrypt"})
    )

    (event,) = collector.poll_events()
    assert event.operation is Operation.ENCRYPT
    assert event.algorithm is None
    assert event.location.function == "BCryptEncrypt"


def test_the_agent_is_chosen_by_host_platform_when_libraries_are_not_pinned() -> None:
    """The collector renders its own agent from the host's platform unless a
    caller pins the libraries — so a Linux run never installs CNG hooks that
    could not possibly resolve."""
    from cbom_binary_scanner._internal.dynamic.hooks import libraries_for_platform

    session = _FakeSession()
    collector = FridaNativeCollector(
        session_factory=_factory(session),
        libraries=libraries_for_platform("linux"),
    )
    collector.attach(_TARGET)

    assert session.script is not None
    # Asserted against the embedded *table*, not the raw text: the agent's
    # comments name CNG functions while explaining the binding chain, and a
    # substring match would pass on those.
    assert '"symbol": "BCryptEncrypt"' not in session.script.source
    assert '"symbol": "EVP_EncryptInit_ex"' in session.script.source
    assert "const PROBES = [];" in session.script.source


# -- the context binding (HMAC/digest re-initialisation) ---------------------


def test_binding_eviction_is_reported_as_a_coverage_fact() -> None:
    """The agent's context->algorithm map is bounded, so a target holding
    more concurrent contexts than the cap loses the oldest bindings. The
    visible symptom is operations that stop naming their algorithm partway
    through a run, which reads as a resolution bug unless the cap says
    otherwise."""
    collector, session = _attached()
    assert session.script is not None
    assert collector.handle_bindings_evicted == 0

    session.script.emit({"kind": "handle-bindings-evicted", "count": 1})
    session.script.emit({"kind": "handle-bindings-evicted", "count": 257})
    assert collector.handle_bindings_evicted == 257

    # The agent reports a running total every 256th eviction, and messages
    # are not ordered across threads — a late-arriving earlier count must not
    # walk the number backwards.
    session.script.emit({"kind": "handle-bindings-evicted", "count": 1})
    assert collector.handle_bindings_evicted == 257
    assert collector.rejected_message_count == 0


def test_a_non_integer_eviction_count_is_ignored_rather_than_trusted() -> None:
    collector, session = _attached()
    assert session.script is not None
    session.script.emit({"kind": "handle-bindings-evicted", "count": "lots"})
    assert collector.handle_bindings_evicted == 0
