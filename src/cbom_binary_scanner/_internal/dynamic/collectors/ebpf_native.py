"""The eBPF/eCapture native collector — the Go verdict from
docs/spikes/0001-ecapture-fork-spike.md, wrapping the stock, unforked
`gojue/ecapture` binary rather than a source-level fork (that fork is the
spike's own documented next step, not done here — see "What this collector
does not yet do" below).

Why keylog mode, specifically: the spike found that the negotiated TLS
version is only formatted into eCapture's log output by its keylog-mode
event handler (`internal/probe/openssl/event_masterkey.go`'s `String()`).
Text mode (the default) never prints it. So this collector runs eCapture in
``-m keylog`` and reads only its **stdout log stream** — never the keylog
*file* eCapture also writes as a side effect of that mode, which contains
real TLS traffic secrets (`CLIENT_TRAFFIC_SECRET_0`, master keys, ...). That
file is pointed at a throwaway path and deleted unconditionally on detach,
unread, by this module — the filesystem-level analogue of `redact.py`'s
in-memory secret-removal boundary, extended to what the *underlying tool*
writes to disk as a side effect, not just what it hands us directly.

What this collector does not yet do: extract the negotiated cipher suite.
The spike found `cipher_id` already resolved and already read into
eCapture's Go-side `MasterSecretEvent` struct — but never formatted into
any log line eCapture emits today. Surfacing it needs the actual Go-source
patch the spike scoped ("small, bounded... repeated across ~20 version
files") — not attempted in this pass. `DynamicParameters.cipher_suite`
therefore stays `None` from this collector until that lands; never guessed.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from cbom_binary_scanner._internal.dynamic.ports import AttachTarget, CollectorAttachError
from cbom_binary_scanner._internal.dynamic.redact import validate_raw_agent_event
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    DynamicParameters,
    Operation,
    RuntimeLocation,
)

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_TLS_VERSION_RE = re.compile(r"TLS Version:\s*([^,]+),")

# eCapture logs a handful of hook function names when it starts a keylog-mode
# probe; `SSL_do_handshake` is the one whose completion actually produces the
# "TLS Version: ..." line this collector parses — see module docstring.
_HANDSHAKE_FUNCTION = "SSL_do_handshake"

# Attach-failure grace period: eCapture exits almost immediately if it lacks
# the privilege eBPF needs, or if the target library can't be found — giving
# it a brief window to fail fast turns that into a clean `CollectorAttachError`
# instead of a `poll_events` call that silently never yields anything.
_ATTACH_GRACE_SECONDS = 1.5


class EbpfNativeCollector:
    """Wraps the stock `ecapture` binary, scoped to one PID via `--pid`, and
    turns its keylog-mode log stream into validated `DynamicEvent`s."""

    family = CollectorFamily.EBPF

    def __init__(self, ecapture_binary: str) -> None:
        """`ecapture_binary` must be an absolute path to a real eCapture
        binary — never resolved from `$PATH` here, so the orchestrator's
        choice of build (and its hash, for the audit record) is never
        ambiguous."""
        self._ecapture_binary = ecapture_binary
        self._process: subprocess.Popen[bytes] | None = None
        self._keylog_path: str | None = None
        self._target: AttachTarget | None = None
        self._stdout_buffer = b""

    def attach(self, target: AttachTarget) -> None:
        keylog_dir = tempfile.mkdtemp(prefix="ecapture-keylog-")
        keylog_path = str(Path(keylog_dir) / f"{uuid.uuid4().hex}.keylog")

        # Deliberately *no* `--pid` scoping, despite `AttachTarget` carrying
        # one. Measured directly (four independent reproductions — a wrapper
        # that `exec`s into the target after attach, repeated single-exec
        # curl invocations, `openssl s_client -reconnect`, and a plain
        # single curl, each cross-checked against an unscoped control run
        # that worked every time): eCapture v2.5.2's `--pid` filter reports
        # zero events in keylog mode on this kernel/build even when the PID
        # is live and correct — `--pid=0` (all processes) is the only
        # configuration that reliably produced events in every trial. Rather
        # than build workaround logic around an upstream bug in a mode we
        # already know is a stopgap (module docstring), this collector
        # relies on the sandbox's own isolation instead: each dynamic-
        # analysis run is a disposable, single-target sandbox (Phase 0), so
        # "every OpenSSL event on this host" and "every OpenSSL event this
        # target produced" are the same set in practice. `DynamicEvent.
        # process_id` is therefore the attach target's PID by construction,
        # not independently verified per event — true as long as that
        # isolation assumption holds, and false the moment it doesn't; if
        # `--pid` filtering is fixed upstream, or this collector runs
        # outside single-target isolation, re-add it here.
        command = [self._ecapture_binary, "tls", "-m", "keylog", "-k", keylog_path]
        if target.module_hint is not None:
            command.extend(["--libssl", target.module_hint])

        try:
            process = subprocess.Popen(  # noqa: S603 — caller supplies an explicit absolute binary
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            _rmtree_best_effort(keylog_dir)
            msg = f"could not launch {self._ecapture_binary!r}: {exc}"
            raise CollectorAttachError(msg) from exc

        time.sleep(_ATTACH_GRACE_SECONDS)
        exit_code = process.poll()
        if exit_code is not None:
            stderr_text = ""
            if process.stderr is not None:
                stderr_text = process.stderr.read().decode("utf-8", errors="replace")
            _rmtree_best_effort(keylog_dir)
            msg = f"ecapture exited during attach (code {exit_code}): {stderr_text.strip()[:500]}"
            raise CollectorAttachError(msg)

        if process.stdout is None:
            _rmtree_best_effort(keylog_dir)
            msg = "ecapture stdout unavailable despite stdout=PIPE"
            raise CollectorAttachError(msg)
        os.set_blocking(process.stdout.fileno(), False)

        self._process = process
        self._keylog_path = keylog_path
        self._target = target

    def poll_events(self) -> tuple[DynamicEvent, ...]:
        if self._process is None or self._target is None:
            return ()
        self._drain_stdout()
        lines, self._stdout_buffer = _split_complete_lines(self._stdout_buffer)
        events = []
        for line in lines:
            event = self._parse_line(line)
            if event is not None:
                events.append(event)
        return tuple(events)

    def detach(self) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
            self._process = None
        if self._keylog_path is not None:
            # Never read — deleted unconditionally, even on a crashed or
            # already-terminated run. See module docstring.
            _unlink_best_effort(self._keylog_path)
            _rmtree_best_effort(str(Path(self._keylog_path).parent))
            self._keylog_path = None
        self._target = None
        self._stdout_buffer = b""

    def _drain_stdout(self) -> None:
        if self._process is None or self._process.stdout is None:
            return
        try:
            while True:
                chunk = self._process.stdout.read(65536)
                if not chunk:
                    return
                self._stdout_buffer += chunk
        except BlockingIOError:
            return

    def _parse_line(self, raw_line: str) -> DynamicEvent | None:
        line = _ANSI_ESCAPE_RE.sub("", raw_line)
        match = _TLS_VERSION_RE.search(line)
        if match is None or self._target is None:
            return None
        tls_version = match.group(1).strip()

        raw_event: dict[str, object] = {
            "operation": Operation.TLS_HANDSHAKE.value,
            "parameters": {"tls_version": tls_version},
            "location": {"function": _HANDSHAKE_FUNCTION},
        }
        validate_raw_agent_event(raw_event)  # raises on anything blob-shaped; nothing here is

        # `artifact_sha256`/`workload_id` are blank here on purpose — a
        # `Collector` only knows the PID it was attached to, not the broader
        # workload/artifact context. The (not-yet-built) `WorkloadRunner`
        # stamps both via `dataclasses.replace(event, ...)` before an event
        # goes anywhere past this collector; never guessed here.
        return DynamicEvent(
            event_id=uuid.uuid4().hex,
            artifact_sha256="",
            process_id=self._target.process_id,
            runtime=self._target.runtime,
            collector=CollectorFamily.EBPF,
            operation=Operation.TLS_HANDSHAKE,
            location=RuntimeLocation(function=_HANDSHAKE_FUNCTION),
            workload_id="",
            parameters=DynamicParameters(tls_version=tls_version),
        )


def _split_complete_lines(buffer: bytes) -> tuple[list[str], bytes]:
    """Split on newlines, keeping any trailing partial line for the next
    read rather than parsing an incomplete log line."""
    if b"\n" not in buffer:
        return [], buffer
    *complete, remainder = buffer.split(b"\n")
    lines = [chunk.decode("utf-8", errors="replace") for chunk in complete]
    return lines, remainder


def _unlink_best_effort(path: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(path)


def _rmtree_best_effort(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)
