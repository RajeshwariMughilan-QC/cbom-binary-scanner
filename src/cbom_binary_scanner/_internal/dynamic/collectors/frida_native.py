"""The Frida native collector — the second `ports.Collector`, and the one
that takes M6 off a single platform.

What it buys over `ebpf_native.py`, concretely:

- **No root.** eCapture needs `CAP_BPF`. Frida attaches with `ptrace`, and
  Yama's default `ptrace_scope=1` already permits attaching to a
  *descendant* — which the sandbox's target always is, because
  `PosixProcessOrchestrator` launched it. A stock unprivileged Ubuntu can
  therefore run dynamic analysis, where the eBPF path refuses.
- **The negotiated cipher suite.** eCapture's keylog mode formats the TLS
  version into its log and never the suite (see that module's docstring).
  This agent reads both off the `SSL` object by calling
  `SSL_get_current_cipher` and `SSL_CIPHER_get_name` directly — the identity
  rule from the architecture doc's §7.1, which in Frida is a `NativeFunction`
  call rather than a userspace NID table.
- **Portability.** `frida` runs on Linux, macOS, Windows and Android. This
  module is therefore *not* Linux-only the way the eBPF collector is, and
  stays in the portable coverage aggregate: everything except the two lines
  that call into `frida` itself is exercised on any OS through the injected
  session factory below.

What it does **not** yet do, stated plainly rather than discovered later:

- Hook coverage is per-platform and finite: 26 hooks and 4 identity probes
  on Windows (OpenSSL + CNG), 17 on Linux (OpenSSL), 30 on macOS
  (OpenSSL + CommonCrypto), and 11 more for JCA when an operator supplies a
  `frida-java-bridge` bundle. A library outside `hooks.SUPPORTED_LIBRARIES`
  is refused by name rather than silently ignored. Windows is *not*
  OpenSSL-only — that was true of this collector's first version and is the
  single most misleading thing that could be said about it now, since most
  Windows software reaches CNG and not OpenSSL.
- Attach happens *after* the sandbox launches the target, so crypto in the
  first milliseconds of process life can be missed. Frida's spawn-gating is
  the real fix and belongs with the device-transport phase, where spawn is
  already the model. Until then this is the same race the eCapture path has.
- **MAC observations are mostly unnamed, and correctly so.** Measured on
  2026-09-24 against a real dynamically linked OpenSSL 3.x on Windows
  (`openssl speed sha256 aes-256-cbc rsa2048`): 16,366 events, zero hooks
  missing, but only 1,959 of 12,407 `mac` events carried an algorithm. The
  cause is not a resolution failure — `HMAC_Init_ex(ctx, key, len, md,
  impl)` is *defined* to accept `md == NULL` to mean "reuse the digest
  already bound to this ctx", and OpenSSL's own re-initialisation path does
  exactly that on every call after the first. Reporting `None` there is the
  honest answer, and the identity rule forbids inferring it from the
  previous call. The real fix is an `IdentityProbe` binding the digest name
  to the `HMAC_CTX` on the naming call and a `HANDLE_LOOKUP` on the rest —
  the same two-level mechanism CNG already needs and has. Not built.

- A statically linked, stripped binary stays out of reach —
  an export lookup needs an export to find. That is precisely the case
  `CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF` exists to report, and this
  collector does not change it. A concrete instance, since it is easy to
  mistake for a broken collector: CPython on Windows links OpenSSL
  *statically* into `_hashlib.pyd`, so attaching to a Python process doing
  `_hashlib.openssl_sha256(...)` yields all 17 OpenSSL hooks reported
  missing and zero events — while the CNG hooks install normally. The
  collector is behaving correctly and saying so; the target simply has no
  `libcrypto` exports.
"""

from __future__ import annotations

import sys
import threading
import uuid
from collections.abc import Callable
from typing import Any, Protocol, cast

from cbom_binary_scanner._internal.dynamic import hooks as hook_table
from cbom_binary_scanner._internal.dynamic.orchestrator import BoundedEventChannel
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget, CollectorAttachError
from cbom_binary_scanner._internal.dynamic.redact import (
    SecretMaterialRejected,
    validate_raw_agent_event,
)
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    DynamicParameters,
    Operation,
    RuntimeLocation,
)
from cbom_binary_scanner._internal.x1.schema import HookLibrary

# Same honesty contract as `runner.py`'s dedup index: drop rather than grow
# unbounded, and count what was dropped. A chatty target hooked on
# `EVP_EncryptInit_ex` can produce events far faster than the orchestrator
# polls, and an unbounded queue would turn that into memory pressure inside
# the scanner rather than a number in a coverage record.
DEFAULT_EVENT_CAPACITY = 4096


class ScriptHandle(Protocol):
    """The part of a Frida script this collector uses."""

    def load(self) -> None: ...

    def unload(self) -> None: ...

    # `Callable[..., Any]`, matching frida's own signature rather than the
    # narrower `-> None` this collector actually passes: a protocol stricter
    # than the API it models does not describe it, and only typechecks on a
    # host where the real package is absent.
    def on(self, signal: str, callback: Callable[..., Any]) -> None: ...


class SessionHandle(Protocol):
    """The part of a Frida session this collector uses."""

    def create_script(self, source: str) -> ScriptHandle: ...

    def detach(self) -> None: ...


# `(process_id, device_id) -> session`. The device is part of the address:
# a pid on a phone and a pid on this host are both just integers, and
# attaching to the wrong one would observe an unrelated program and report
# it as the target.
SessionFactory = Callable[[int, str | None], SessionHandle]


def attach_with_frida(process_id: int, device_id: str | None = None) -> SessionHandle:
    """The real factory. `frida` is imported here rather than at module
    scope on purpose: it is an optional dependency (`pip install
    cbom-binary-scanner[dynamic]`), and importing this module must not fail
    on a host that will never run a dynamic pass. The `ImportError` becomes a
    `CollectorAttachError` the same way any other attach failure does, so the
    caller gets a coverage record naming the cause instead of a traceback."""
    try:
        import frida
    except ImportError as exc:  # pragma: no cover — requires frida absent *and* a real attach
        msg = f"the frida package is not installed: {exc}"
        raise CollectorAttachError(msg) from exc
    return _attach(frida, process_id, device_id)


def _attach(frida: Any, process_id: int, device_id: str | None) -> SessionHandle:
    """`cast`, and why it is not papering over a real mismatch: frida 17
    declares `Session` and `Script` as native-backed classes whose methods
    are not visible to a type checker (`class Script: def __init__(self,
    *args, **kwargs)`), so structural conformance to the protocols above
    cannot be *proven* statically even though it holds at runtime and is
    asserted by this module's tests against a fake of the same shape. The
    cast marks that boundary rather than claiming the checker is wrong
    about something it could have checked.
    """
    if device_id is None:
        return cast("SessionHandle", frida.attach(process_id))
    device = frida.get_device(device_id)
    return cast("SessionHandle", device.attach(process_id))


class FridaNativeCollector:
    """Attaches a Frida agent, rendered from the X1 hook table, to a process
    the sandbox already launched.

    `session_factory` is injected so the whole lifecycle — attach failure,
    message handling, redaction rejection, bounded queueing, detach ordering
    — is testable without `frida` installed and on any OS. Production passes
    nothing and gets `attach_with_frida`.
    """

    family = CollectorFamily.FRIDA

    def __init__(
        self,
        *,
        session_factory: SessionFactory | None = None,
        capacity: int = DEFAULT_EVENT_CAPACITY,
        agent_source: str | None = None,
        libraries: frozenset[HookLibrary] | None = None,
        java_bridge_source: str | None = None,
    ) -> None:
        self._session_factory = (
            session_factory if session_factory is not None else attach_with_frida
        )
        self._agent_source = agent_source
        # `None` means "decide from this host": CNG symbols do not exist on
        # Linux and installing hooks that can never resolve would fill every
        # run's coverage with meaningless "missing" entries.
        self._libraries = libraries
        # A compiled `frida-java-bridge` bundle, or `None`. Without it the
        # JCA hooks install nothing and the agent says so — frida 17 has no
        # Java support of its own.
        self._java_bridge_source = java_bridge_source
        self._probes_installed: list[str] = []
        self._probes_missing: list[str] = []
        self._session: SessionHandle | None = None
        self._script: ScriptHandle | None = None
        self._target: AttachTarget | None = None
        # `BoundedEventChannel` is a plain deque, and `on('message')` fires on
        # a Frida-owned thread while `poll_events` runs on the orchestrator's.
        # The lock is this collector's responsibility, not the channel's —
        # every other user of it is single-threaded and should not pay for
        # synchronisation it does not need.
        self._lock = threading.Lock()
        self._events: BoundedEventChannel[DynamicEvent] = BoundedEventChannel(capacity)
        self._hooks_installed: list[str] = []
        self._hooks_missing: list[str] = []
        self._handle_bindings_evicted = 0
        self._hooks_failed: list[str] = []
        self._identity_failures: list[str] = []
        self._java_unavailable = False
        self._java_ready = False
        self._rejected_messages = 0

    # -- ports.Collector -------------------------------------------------

    def attach(self, target: AttachTarget) -> None:
        try:
            source = (
                self._agent_source if self._agent_source is not None else self._render_agent(target)
            )
        except hook_table.UnsupportedHookLibrary as exc:
            raise CollectorAttachError(str(exc)) from exc

        try:
            session = self._session_factory(target.process_id, target.device_id)
        except CollectorAttachError:
            raise
        except Exception as exc:
            # Frida raises its own exception types (ProcessNotFoundError,
            # PermissionDeniedError, ...) which this module deliberately does
            # not import — catching them by name would make `frida` a hard
            # dependency of the error path. The message carries the detail.
            msg = f"could not attach to pid {target.process_id}: {exc}"
            raise CollectorAttachError(msg) from exc

        try:
            script = session.create_script(source)
            script.on("message", self._on_message)
            script.load()
        except Exception as exc:
            # The session is live but unusable; drop it here rather than
            # leaving a half-attached collector for `detach` to discover.
            _suppress(session.detach)
            msg = f"could not load the agent into pid {target.process_id}: {exc}"
            raise CollectorAttachError(msg) from exc

        self._session = session
        self._script = script
        self._target = target

    def poll_events(self) -> tuple[DynamicEvent, ...]:
        with self._lock:
            return self._events.drain()

    def detach(self) -> None:
        """Unload the agent, then detach the session, then forget both.

        Every step is suppressed individually: the common case for this
        method is a target that has already exited, where unloading a script
        from a dead process raises and detaching afterwards is still both
        necessary and safe. `ports.Collector.detach` requires that this never
        raise, including after a failed or partial `attach`.
        """
        if self._script is not None:
            _suppress(self._script.unload)
            self._script = None
        if self._session is not None:
            _suppress(self._session.detach)
            self._session = None
        self._target = None

    def _render_agent(self, target: AttachTarget) -> str:
        """The agent for *this* target: its runtime decides first, the host
        platform second. A JVM or Android target is reached through the Java
        bridge wherever it runs, and a native target's libraries depend on
        the platform it runs on."""
        libraries = (
            self._libraries
            if self._libraries is not None
            else hook_table.libraries_for(target.runtime, sys.platform)
        )
        return hook_table.render_agent_for(libraries, java_bridge_source=self._java_bridge_source)

    # -- coverage facts --------------------------------------------------

    @property
    def dropped_event_count(self) -> int:
        with self._lock:
            return self._events.dropped_count

    @property
    def hooks_installed(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._hooks_installed)

    @property
    def hooks_missing(self) -> tuple[str, ...]:
        """Symbols the agent looked for and did not find in the target.

        A coverage fact, not an error: a client binary that links libcrypto
        but not libssl legitimately has no `SSL_do_handshake`. What it must
        never become is silence — "the symbol was absent" and "the function
        was never called" are different findings and are kept apart here.
        """
        with self._lock:
            return tuple(self._hooks_missing)

    @property
    def hooks_failed(self) -> tuple[str, ...]:
        """Symbols whose installation raised inside the agent.

        Kept separate from `hooks_missing` because the two mean opposite
        things about *whose* fault it is: a missing symbol is a fact about
        the target, while a failed install is a bug in the agent or an
        incompatibility with the Frida version in use. Conflating them hid
        exactly that during this collector's first real run — every hook
        reported as "missing" when the true cause was an API removed in
        Frida 17, which reads as "this binary does no crypto".
        """
        with self._lock:
            return tuple(self._hooks_failed)

    @property
    def identity_failures(self) -> tuple[str, ...]:
        """Hooks that fired but whose algorithm could not be resolved.

        Partial coverage, stated as such: the operation was genuinely
        observed, so discarding the event would lose a real finding, while
        reporting it without this record would imply the library declined to
        name its algorithm rather than that this agent failed to ask
        correctly.
        """
        with self._lock:
            return tuple(self._identity_failures)

    @property
    def probes_installed(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._probes_installed)

    @property
    def probes_missing(self) -> tuple[str, ...]:
        """Identity probes that could not be installed.

        Distinct from a missing *hook*: a missing probe costs algorithm
        names on operations that are still observed, whereas a missing hook
        costs the observation entirely.
        """
        with self._lock:
            return tuple(self._probes_missing)

    @property
    def java_unavailable(self) -> bool:
        """Whether the agent found no reachable Java VM in the target.

        Only meaningful when JCA hooks were requested. `True` means the
        managed half of the observation did not happen — which must reach a
        coverage record, because a JVM target with no managed findings and a
        JVM target the bridge could not enter look identical otherwise.
        """
        with self._lock:
            return self._java_unavailable

    @property
    def java_ready(self) -> bool:
        """Whether the Java bridge actually entered the target's VM."""
        with self._lock:
            return self._java_ready

    @property
    def handle_bindings_evicted(self) -> int:
        """Context->algorithm bindings the agent discarded at its cap.

        Non-zero is a coverage fact, not an error: the target allocated more
        concurrent crypto contexts than the agent will track, so some
        operations after that point report no algorithm. Bounded on purpose —
        an unbounded map would grow inside the process being analysed.
        """
        with self._lock:
            return self._handle_bindings_evicted

    @property
    def rejected_message_count(self) -> int:
        """Messages the redaction boundary refused, or that were malformed.

        Non-zero means the agent sent something it should not have. That is a
        bug in the agent rather than a property of the target, and it is
        counted rather than logged because the whole point of the boundary is
        that suspected secret material does not propagate — including into a
        log line.
        """
        with self._lock:
            return self._rejected_messages

    # -- agent protocol --------------------------------------------------

    def _on_message(self, message: object, data: object = None) -> None:
        """Called on a Frida-owned thread.

        Must never raise: an exception here propagates into Frida's message
        loop and takes the agent down, turning a single malformed message
        into a lost run. Everything is therefore counted rather than thrown.
        """
        try:
            self._handle_message(message, data)
        except Exception:
            with self._lock:
                self._rejected_messages += 1

    def _handle_message(self, message: object, data: object) -> None:
        if data is not None:
            # The agent has no legitimate reason to send a binary payload:
            # every field it reports is a name, a number or a NID already
            # resolved to a string. A `data` block is the one shape that
            # could carry key material past a field-name check, so it is
            # refused outright rather than inspected.
            with self._lock:
                self._rejected_messages += 1
            return
        if not isinstance(message, dict):
            with self._lock:
                self._rejected_messages += 1
            return
        if message.get("type") == "error":
            # A script-level error (a bad hook, a crashed callback). Counted
            # as a rejected message so it surfaces, and not re-raised: the
            # runner's `DYNAMIC_AGENT_CRASHED` path is for a collector that
            # cannot continue, which this one still can.
            with self._lock:
                self._rejected_messages += 1
            return
        payload = message.get("payload")
        if not isinstance(payload, dict):
            with self._lock:
                self._rejected_messages += 1
            return
        self._handle_payload(payload)

    def _handle_payload(self, payload: dict[str, object]) -> None:
        kind = payload.get("kind")
        if kind == "hook-installed":
            self._record_symbol(self._hooks_installed, payload.get("symbol"))
            # A symbol reported missing earlier and installed now is not
            # missing: the library carrying it was loaded after attach, which
            # is the ordinary case for a plugin host or a lazily-imported
            # extension. Reconciled here rather than left for a reader to
            # notice the symbol appears in both lists.
            symbol = payload.get("symbol")
            if isinstance(symbol, str):
                with self._lock:
                    self._hooks_missing = [s for s in self._hooks_missing if s != symbol]
            return
        if kind == "hook-missing":
            self._record_symbol(self._hooks_missing, payload.get("symbol"))
            return
        if kind == "hook-failed":
            self._record_symbol(self._hooks_failed, payload.get("symbol"))
            return
        if kind == "identity-failed":
            # The hook fired and the operation is still reported; only the
            # algorithm could not be resolved. A third category on purpose:
            # counting this as a rejection would hide a working observation,
            # and counting it as success would claim an identity nobody
            # resolved.
            self._record_symbol(self._identity_failures, payload.get("symbol"))
            return
        if kind == "probe-installed":
            self._record_symbol(self._probes_installed, payload.get("symbol"))
            return
        if kind in ("probe-missing", "probe-failed"):
            # A probe that did not install means the hooks depending on it
            # will report operations without algorithms. Recorded so that
            # gap has a cause, rather than looking like a library that
            # declined to name what it was doing.
            self._record_symbol(self._probes_missing, payload.get("symbol"))
            return
        if kind == "handle-bindings-evicted":
            # The agent's context->algorithm map hit its cap and began
            # discarding the oldest bindings. Recorded because the visible
            # symptom is otherwise inexplicable: operations on a long-lived
            # context start reporting no algorithm partway through a run,
            # which looks like a resolution bug rather than a stated limit.
            count = payload.get("count")
            if isinstance(count, int):
                with self._lock:
                    self._handle_bindings_evicted = max(self._handle_bindings_evicted, count)
            return
        if kind == "java-ready":
            # A VM that appeared after the agent loaded — the normal case
            # under spawn-gating, where the target is frozen before `libjvm`
            # is mapped. Clears the earlier report rather than leaving both
            # facts standing.
            with self._lock:
                self._java_unavailable = False
                self._java_ready = True
            return
        if kind == "java-unavailable":
            # Not a rejection and not silence: the agent asked the process
            # for a Java VM and there was not one it could reach. An Android
            # or JVM target that reports this observed *no managed crypto at
            # all*, and the difference between that and an app which simply
            # did none is the whole reason this is recorded.
            with self._lock:
                if not self._java_ready:
                    self._java_unavailable = True
            return
        if kind == "agent-ready":
            return
        if kind != "observation":
            with self._lock:
                self._rejected_messages += 1
            return

        event = self._event_from(payload)
        if event is None:
            return
        with self._lock:
            self._events.put(event)

    def _record_symbol(self, into: list[str], symbol: object) -> None:
        if isinstance(symbol, str):
            with self._lock:
                into.append(symbol)

    def _event_from(self, payload: dict[str, object]) -> DynamicEvent | None:
        """Turn one validated agent observation into a `DynamicEvent`.

        `validate_raw_agent_event` runs first and unconditionally — no
        collector may construct a `DynamicEvent` from agent output without
        it. A rejection is counted, never logged: the rejection message names
        the shape of the violation, and even that must not travel with the
        value attached.
        """
        try:
            validate_raw_agent_event(payload)
        except SecretMaterialRejected:
            with self._lock:
                self._rejected_messages += 1
            return None

        target = self._target
        if target is None:
            return None

        operation = _operation_from(payload.get("operation"))
        if operation is None:
            with self._lock:
                self._rejected_messages += 1
            return None

        algorithm = payload.get("algorithm")
        location = payload.get("location")
        location = location if isinstance(location, dict) else {}
        parameters = payload.get("parameters")
        parameters = parameters if isinstance(parameters, dict) else {}

        return DynamicEvent(
            event_id=uuid.uuid4().hex,
            # `artifact_sha256` and `workload_id` are stamped by
            # `DefaultWorkloadRunner`, which is the only layer that knows
            # them — same contract `ebpf_native.py` documents.
            artifact_sha256="",
            workload_id="",
            process_id=target.process_id,
            runtime=target.runtime,
            collector=CollectorFamily.FRIDA,
            operation=operation,
            algorithm=algorithm if isinstance(algorithm, str) else None,
            location=RuntimeLocation(
                function=_text(location.get("function")),
                module_path=_text(location.get("module_path")),
            ),
            parameters=DynamicParameters(
                key_size_bits=_positive_int(parameters.get("key_size_bits")),
                curve=_text(parameters.get("curve")),
                tls_version=_text(parameters.get("tls_version")),
                cipher_suite=_text(parameters.get("cipher_suite")),
            ),
        )


_OPERATION_BY_VALUE = {operation.value: operation for operation in Operation}


def _operation_from(value: object) -> Operation | None:
    """An unrecognised operation is refused rather than defaulted. The agent
    only ever sends values rendered from `hooks.OPERATION_BY_HOOK`, so
    anything else means the two sides have drifted — which must be visible,
    not smoothed over into a plausible-looking event."""
    return _OPERATION_BY_VALUE.get(value) if isinstance(value, str) else None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _positive_int(value: object) -> int | None:
    """`bool` is an `int` in Python, and a JSON `true` reaching a key-size
    field would otherwise become `1`."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _suppress(action: Callable[[], object]) -> None:
    try:
        action()
    except Exception:
        return


def build_collector(
    session_factory: SessionFactory | None = None,
    libraries: frozenset[HookLibrary] | None = None,
) -> FridaNativeCollector:
    """Factory used by `observe.CollectorRegistry`. Separate from the
    constructor so the registry's `CollectorFactory` signature stays
    `(host) -> Collector` without the host having to know this collector's
    keyword arguments."""
    return FridaNativeCollector(session_factory=session_factory, libraries=libraries)


def supported_hook_count() -> int:
    """How many probes this agent installs. Reported by the host preflight so
    "Frida is available" and "Frida will actually instrument something" are
    not the same claim."""
    return len(hook_table.hooks_for())
