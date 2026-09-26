"""M6 — dynamic analysis (Phase 9, see docs/decisions/0009-m6-dynamic-analysis-kickoff.md).

Optional module that enriches the static scanner's findings with what a
target artifact was actually observed to invoke at runtime. Reads M7's first
correlation pass for seed targets static analysis couldn't resolve, and its
own output re-enters correlation as a second pass — it does not replace or
bypass static evidence (see the never-downgrades rule, `evidence.InvokedStatus`).

This package is being built phase-by-phase per the merged M6 plan. Current
state (2026-09-18): wired into `scan()` via its `dynamic=` parameter, and
end-to-end on two collectors —

- `collectors/ebpf_native.py` — Linux native, needs root and an eCapture
  build; reports the negotiated TLS version but not the cipher suite.
- `collectors/frida_native.py` — OpenSSL on any host `frida` runs on,
  *unprivileged* (Yama permits attaching to a descendant, and the sandbox
  always launches the target as one), and reports the negotiated cipher
  suite the eCapture path cannot.

Still absent, and reported as coverage gaps rather than silence: a Windows
`ports.SandboxRunner` (so Windows *targets* cannot be launched at all, only
Windows hosts observed), a device transport for Android, the Java bridge for
JVM/Android, the CLR profiler for .NET, and agent support for the CNG,
CommonCrypto and JCA hooks the knowledge base already carries. See
docs/plans/m6-frida-collector.md for which phase owns each.
"""

from __future__ import annotations
