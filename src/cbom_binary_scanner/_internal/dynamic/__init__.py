"""M6 — dynamic analysis (Phase 9, see docs/decisions/0009-m6-dynamic-analysis-kickoff.md).

Optional module that enriches the static scanner's findings with what a
target artifact was actually observed to invoke at runtime. Reads M7's first
correlation pass for seed targets static analysis couldn't resolve, and its
own output re-enters correlation as a second pass — it does not replace or
bypass static evidence (see the never-downgrades rule, `evidence.InvokedStatus`).

This package is being built phase-by-phase per the merged M6 plan. Current
state: Phase 1 (event contract, redaction boundary, collector ports) only —
no collector (`ebpf_native.py`/`frida_native.py`/...) and no orchestrator
exist yet. Nothing here is wired into `scan()`.
"""

from __future__ import annotations
