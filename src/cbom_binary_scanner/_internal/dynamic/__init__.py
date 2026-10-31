"""M6: dynamic analysis (ADR 0009).

Optional. Adds what a target was observed to invoke at runtime. Its output
joins correlation as extra evidence; it never replaces or downgrades static
findings (`evidence.InvokedStatus`). Enabled through `scan(dynamic=...)`.

Collectors:
- `collectors/ebpf_native.py`: Linux, needs root and eCapture; reports the
  TLS version, not the cipher suite.
- `collectors/frida_native.py`: any host Frida runs on, unprivileged (the
  target is a descendant); reports the cipher suite too.

Not built yet (reported as coverage gaps): Windows target launching, Android
device transport, Java bridge, .NET CLR profiler, and agent support for
CNG/CommonCrypto/JCA hooks. Ownership: docs/plans/m6-frida-collector.md.
"""

from __future__ import annotations
