"""Frida native collector.

Advantages over `ebpf_native.py`:
- No root: attaches with `ptrace`; Yama's default allows attaching to a
  descendant, which the sandboxed target always is.
- Cipher suite: calls `SSL_get_current_cipher` and `SSL_CIPHER_get_name`.
- Portable: Linux, macOS, Windows, Android. Only the two `frida` calls are
  platform-bound; the rest is tested on any OS via an injected session factory.

Limitations:
- Finite hooks: Windows 26 + 4 identity probes (OpenSSL + CNG), Linux 17
  (OpenSSL), macOS 30 (OpenSSL + CommonCrypto), plus 11 JCA hooks with an
  operator-supplied `frida-java-bridge`. Other libraries are refused by name.
- Attaches after launch, so the first milliseconds can be missed (fixed by
  spawn-gating in `devices.py`).
- Most MAC events have no algorithm: `HMAC_Init_ex` with `md == NULL` reuses
  the ctx's digest (1,959 of 12,407 named on `openssl speed`). Fix: an
  `IdentityProbe` binding the digest to the `HMAC_CTX`. Not built.
- Static, stripped binaries have no exports to hook
  (`DYNAMIC_STATIC_LINK_REQUIRES_EBPF`). E.g. CPython on Windows links
  OpenSSL statically into `_hashlib.pyd`: all 17 OpenSSL hooks missing, CNG fine.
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
    """Production session factory. Imports `frida` lazily (optional `dynamic` extra).

    A missing `frida` becomes `CollectorAttachError`, so the caller gets a coverage record."""
    try:
        import frida
    except ImportError as exc:  # pragma: no cover — requires frida absent *and* a real attach
        msg = f"the frida package is not installed: {exc}"
        raise CollectorAttachError(msg) from exc
    return _attach(frida, process_id, device_id)


def _attach(frida: Any, process_id: int, device_id: str | None) -> SessionHandle:
    """Attach and load the script.

    The `cast` is needed because frida 17's native classes are opaque to type
    checkers; tests check the shape with a fake.
    """
    if device_id is None:
        return cast("SessionHandle", frida.attach(process_id))
    device = frida.get_device(device_id)
    return cast("SessionHandle", device.attach(process_id))


class FridaNativeCollector:
    """Attach a Frida agent, rendered from the X1 hook table, to a sandbox-launched process.

    `session_factory` is injectable so the lifecycle is testable without frida;
    production uses `attach_with_frida`.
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
        """Unload the agent, detach the session, forget both.

        Each step's errors are suppressed (the target has often exited). Never
        raises, even after a failed `attach`.
        """
        if self._script is not None:
            _suppress(self._script.unload)
            self._script = None
        if self._session is not None:
            _suppress(self._session.detach)
            self._session = None
        self._target = None

    def _render_agent(self, target: AttachTarget) -> str:
        """Agent for this target, chosen by runtime first (Java bridge), then platform."""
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
        """Symbols the agent did not find in the target.

        A coverage fact: "symbol absent" is different from "never called".
        """
        with self._lock:
            return tuple(self._hooks_missing)

    @property
    def hooks_failed(self) -> tuple[str, ...]:
        """Symbols whose hook installation raised in the agent.

        Separate from `hooks_missing`: a failed install is an agent or Frida-version
        problem, not a property of the target (once, a Frida 17 API change made
        every hook look "missing").
        """
        with self._lock:
            return tuple(self._hooks_failed)

    @property
    def identity_failures(self) -> tuple[str, ...]:
        """Hooks that fired but whose algorithm could not be resolved (partial coverage)."""
        with self._lock:
            return tuple(self._identity_failures)

    @property
    def probes_installed(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._probes_installed)

    @property
    def probes_missing(self) -> tuple[str, ...]:
        """Identity probes that could not be installed.

        A missing probe loses algorithm names; a missing hook loses the observation.
        """
        with self._lock:
            return tuple(self._probes_missing)

    @property
    def java_unavailable(self) -> bool:
        """True if JCA hooks were requested but no Java VM was reachable in the target."""
        with self._lock:
            return self._java_unavailable

    @property
    def java_ready(self) -> bool:
        """Whether the Java bridge actually entered the target's VM."""
        with self._lock:
            return self._java_ready

    @property
    def handle_bindings_evicted(self) -> int:
        """Context -> algorithm bindings dropped at the agent's cap.

        Non-zero means some later operations have no algorithm. The cap keeps
        memory bounded inside the target.
        """
        with self._lock:
            return self._handle_bindings_evicted

    @property
    def rejected_message_count(self) -> int:
        """Messages the redaction boundary refused or that were malformed.

        Non-zero means an agent bug. Counted, not logged, so suspected secrets do
        not reach logs.
        """
        with self._lock:
            return self._rejected_messages

    # -- agent protocol --------------------------------------------------

    def _on_message(self, message: object, data: object = None) -> None:
        """Handle one agent message on a Frida thread. Never raises; problems are counted."""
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
        """Turn one agent observation into a `DynamicEvent`.

        `validate_raw_agent_event` always runs first. Rejections are counted, never logged.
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
    """Map an agent operation string; unknown values are refused (the two sides have drifted)."""
    return _OPERATION_BY_VALUE.get(value) if isinstance(value, str) else None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _positive_int(value: object) -> int | None:
    """Positive `int` or `None`. Rejects `bool` (JSON `true` would otherwise become 1)."""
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
    """`(host) -> Collector` factory for `observe.CollectorRegistry`."""
    return FridaNativeCollector(session_factory=session_factory, libraries=libraries)


def supported_hook_count() -> int:
    """Number of probes the agent installs (reported by the host preflight)."""
    return len(hook_table.hooks_for())
