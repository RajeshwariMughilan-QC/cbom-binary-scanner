"""Tests for the eBPF/eCapture native collector.

Skipped as a whole on non-Linux (POSIX shebang-script subprocess behavior,
matching `orchestrator.py`'s own documented Linux/eBPF-only scope — see
`collectors/ebpf_native.py`'s module docstring). Parsing logic needs no
subprocess or privilege and is tested directly. The end-to-end test (real
`ecapture` binary, real curl, requires root/eBPF) only runs when
`ECAPTURE_BINARY` names a real binary — skipped everywhere else, including
default CI, rather than silently no-op'd or made to fail where the
substrate isn't available.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="eBPF collector is Linux-only"
)

from cbom_binary_scanner._internal.dynamic.collectors.ebpf_native import (  # noqa: E402
    EbpfNativeCollector,
    _split_complete_lines,
)
from cbom_binary_scanner._internal.dynamic.ports import (  # noqa: E402
    AttachTarget,
    CollectorAttachError,
)
from cbom_binary_scanner._internal.dynamic.schema import (  # noqa: E402
    CollectorFamily,
    Operation,
    RuntimeKind,
)

# --- pure parsing, no subprocess involved -----------------------------------


def test_split_complete_lines_keeps_trailing_partial_line() -> None:
    lines, remainder = _split_complete_lines(b"line one\nline two\npartial")
    assert lines == ["line one", "line two"]
    assert remainder == b"partial"


def test_split_complete_lines_returns_nothing_with_no_newline_yet() -> None:
    lines, remainder = _split_complete_lines(b"still buffering")
    assert lines == []
    assert remainder == b"still buffering"


def _attached_collector() -> EbpfNativeCollector:
    collector = EbpfNativeCollector(ecapture_binary="/does/not/matter/for/this/test")
    collector._target = AttachTarget(process_id=4321, runtime=RuntimeKind.NATIVE)
    return collector


def test_parse_line_extracts_tls_version() -> None:
    collector = _attached_collector()
    line = (
        "2026-09-03T12:22:18Z INF TLS Version: TLS 1.3, "
        "ClientRandom: 8f4c31072b1be86f probe=OpenSSL"
    )
    event = collector._parse_line(line)
    assert event is not None
    assert event.operation == Operation.TLS_HANDSHAKE
    assert event.parameters.tls_version == "TLS 1.3"
    assert event.process_id == 4321
    assert event.runtime == RuntimeKind.NATIVE
    assert event.collector == CollectorFamily.EBPF
    assert event.location.function == "SSL_do_handshake"


def test_parse_line_strips_ansi_color_codes() -> None:
    collector = _attached_collector()
    line = "\x1b[90m2026-09-03T12:22:18Z\x1b[0m \x1b[32mINF\x1b[0m TLS Version: TLS 1.2, X"
    event = collector._parse_line(line)
    assert event is not None
    assert event.parameters.tls_version == "TLS 1.2"


def test_parse_line_returns_none_for_unrelated_log_line() -> None:
    collector = _attached_collector()
    event = collector._parse_line("2026-09-03T12:22:18Z INF Probe started probe=OpenSSL")
    assert event is None


def test_parse_line_returns_none_before_attach() -> None:
    collector = EbpfNativeCollector(ecapture_binary="/does/not/matter")
    event = collector._parse_line("TLS Version: TLS 1.3, ClientRandom: aa")
    assert event is None


def test_never_reads_the_client_random_value_into_the_event() -> None:
    # ClientRandom is public (not a decryption secret) but carries no CBOM
    # value and is deliberately never parsed into the event at all — only
    # tls_version is extracted from this log line.
    collector = _attached_collector()
    event = collector._parse_line(
        "TLS Version: TLS 1.3, ClientRandom: deadbeefcafefeed0123456789abcdef"
    )
    assert event is not None
    assert "deadbeef" not in str(event.to_dict())


def test_poll_events_returns_empty_before_attach() -> None:
    collector = EbpfNativeCollector(ecapture_binary="/does/not/matter")
    assert collector.poll_events() == ()


def test_detach_before_attach_does_not_raise() -> None:
    EbpfNativeCollector(ecapture_binary="/does/not/matter").detach()  # must not raise


def test_attach_to_a_nonexistent_binary_raises_collector_attach_error() -> None:
    collector = EbpfNativeCollector(ecapture_binary="/definitely/does/not/exist/ecapture")
    with pytest.raises(CollectorAttachError):
        collector.attach(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE))


def test_attach_to_a_binary_that_exits_immediately_raises_collector_attach_error(
    tmp_path: Path,
) -> None:
    fake_binary = tmp_path / "fake-ecapture"
    fake_binary.write_text("#!/bin/sh\necho 'permission denied' 1>&2\nexit 1\n")
    fake_binary.chmod(0o755)
    collector = EbpfNativeCollector(ecapture_binary=str(fake_binary))
    with pytest.raises(CollectorAttachError, match="permission denied"):
        collector.attach(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE))


# --- real end-to-end, gated behind an explicit env var + root -------------

_ECAPTURE_BINARY = os.environ.get("ECAPTURE_BINARY")
_HAS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.mark.skipif(
    not (_ECAPTURE_BINARY and _HAS_ROOT and sys.platform.startswith("linux")),
    reason="requires ECAPTURE_BINARY set to a real ecapture binary, run as root, on Linux",
)
def test_end_to_end_against_a_real_curl_tls_handshake() -> None:
    assert _ECAPTURE_BINARY is not None
    collector = EbpfNativeCollector(ecapture_binary=_ECAPTURE_BINARY)
    curl = shutil.which("curl")
    assert curl is not None, "curl must be installed for this end-to-end test"

    # The target waits before its first handshake, so the handshake happens
    # strictly *after* `attach` returns (which itself blocks for eCapture's
    # ~1-2s probe-setup). Racing a short-lived curl against probe setup made
    # this test flaky — it passed or failed on network timing alone.
    #
    # `sleep, then exec` is safe here specifically because this collector no
    # longer passes `--pid` (see `attach`'s comment): the exec-replaces-the-
    # tracked-image problem that broke PID-scoped runs is irrelevant when
    # nothing is scoped by PID.
    url = "https://example.com"
    shell = shutil.which("sh")
    assert shell is not None, "a POSIX shell must be available for this end-to-end test"
    target_process = subprocess.Popen(  # noqa: S603
        [shell, "-c", f"sleep 4; exec {curl} -s --max-time 15 -o /dev/null {url}"]
    )
    try:
        collector.attach(AttachTarget(process_id=target_process.pid, runtime=RuntimeKind.NATIVE))
        deadline = time.monotonic() + 15
        events: list[object] = []
        while time.monotonic() < deadline and not events:
            events.extend(collector.poll_events())
            time.sleep(0.2)
    finally:
        collector.detach()
        target_process.wait(timeout=20)

    assert len(events) >= 1
    event = events[0]
    assert event.operation == Operation.TLS_HANDSHAKE  # type: ignore[attr-defined]
    assert event.parameters.tls_version is not None  # type: ignore[attr-defined]
