# Spike 0001 — eCapture fork, algorithm-metadata retargeting

**Date:** 2026-09-03
**Status:** Go
**Phase:** 8 (per `docs/decisions/0001-phase-plan.md`) — go/no-go memo, not shipped code.
**Spike, as originally scoped** (`cbom-scanner-development-context.md` §8): *"eCapture fork —
retarget event extraction from plaintext to algorithm metadata. 3 days. Kill criterion: if the
probe points don't expose cipher context, the hook table needs different anchors."*

## Environment

WSL2 Ubuntu 24.04.3 LTS, kernel `6.18.33.2-microsoft-standard-WSL2`. Confirmed before testing:
`CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_UPROBES=y`, `CONFIG_UPROBE_EVENTS=y`,
and a real `/sys/kernel/btf/vmlinux` (6.6 MB) once queried as root — an initial non-root check
falsely reported no BTF, caused by MSYS/Git-Bash path-mangling on the bare `/sys/...` argument,
not a real kernel limitation. Root access available (`wsl -u root`).

**Caveat carried forward, not resolved here:** this is a dev-machine validation, not the actual
Phase 0 sandbox/container substrate M6 will run on. Re-run this same smoke test against the real
target image (a standard container base, e.g. Ubuntu 22.04/24.04) as part of Phase 0's
orchestrator work — no reason to expect regression, since that's a *more* standard kernel than a
custom WSL2 build, but it hasn't been directly checked.

## Test 1 — does eCapture attach and function at all, unmodified

Downloaded the official `ecapture-v2.5.2-linux-amd64` release binary (no build toolchain
required). Ran `ecapture tls --libssl=/lib/x86_64-linux-gnu/libssl.so.3` as root, then issued
`curl https://example.com` from the same host.

Result: attached successfully. Log confirms `ssl_version="openssl 3.0.13"` auto-detected,
`num_probes=14`, bytecode `openssl_3_0_0_kern_noncore.o` loaded (the non-CO-RE fallback path —
exercised automatically, a good resilience signal for kernels without usable BTF). Captured and
decrypted the real HTTP/2 request and response in plaintext, correctly reassembled from the TLS
record stream. The tool works against a standard distro OpenSSL package with zero
fixture-building or offset work supplied by us — it already ships one for 3.0.13.

## Test 2 — source inspection: is cipher/algorithm context reachable at the probe points

Cloned `gojue/ecapture` (not just the binary) and read the OpenSSL 3.0 probe path directly:
`kern/openssl_3_0_0_kern.c`, `utils/openssl_3_0_offset.c`, `internal/probe/openssl/event*.go`.

Findings:

- `utils/openssl_3_0_offset.c` already resolves and compiles in, as constants:
  `ssl_session_st->cipher` (`0x2f8`), `ssl_session_st->cipher_id` (`0x300`), and
  `ssl_cipher_st->id` (`0x18`). This is exactly the struct-layout reverse-engineering the hook
  table needs — already done, for this OpenSSL version, by eCapture's own offset generator.
- The kernel→userspace wiring for `cipher_id` **already exists and already ships**:
  `internal/probe/openssl/event_masterkey.go`'s `MasterSecretEvent` struct has a live
  `CipherId uint32` field, populated whenever keylog-mode capture runs (used today to pick the
  right hash algorithm for TLS 1.3 traffic-secret derivation — not surfaced as a general fact).
- `internal/probe/openssl/event.go` already has a `TlsVersion` type mapping the raw negotiated
  version integer to a name (`TLS1_2_VERSION`, `TLS1_3_VERSION`, etc.) — the same shape of
  lookup table a `cipher_id → "TLS_AES_256_GCM_SHA384"` mapping would need.
- The GoTLS module (`kern/gotls_kern.c`, `gotls_probe.go`, `go_instructions_{amd64,arm64}.go`) is
  real, present, and does Go-binary instruction-level offset resolution — confirms the second
  original rationale for choosing eCapture (Go's static linking defeats most hookers). Not
  live-tested in this session (time-boxed); worth a half-day follow-up before Phase 2 GoTLS work.

**Kill criterion verdict: does not fire.** The probe points expose cipher context. The hard part
(locating the right memory offset across OpenSSL's changing struct layouts) is already solved,
and the kernel-to-userspace delivery path for the exact field the hook table wants already
exists in production code — just gated to keylog mode and not yet named/surfaced generally.

## What's actually left to build

Smaller than "retarget event extraction" implied — closer to "extend an existing event, add a
name table":

1. Surface `cipher_id` (and the already-decoded TLS version) in the default connection/text-mode
   event path, not just keylog mode.
2. A `cipher_id → canonical name` lookup table (IANA TLS Cipher Suite Registry) — same shape as
   the existing `TlsVersion` mapping in `event.go`, sourced from X1 per the architecture doc's
   "one registry, all consumers" rule rather than hand-typed here.
3. Repeat step 1's edit across the other version-specific kern files (~15 OpenSSL variants,
   `openssl_1_0_2a` through `openssl_3_5_0`, plus ~5 BoringSSL variants) — each is the same small
   change, so this is mechanical multiplication of a known edit, not open-ended research. Budget
   the count explicitly rather than treating it as one edit.
4. Validate against **system** OpenSSL/BoringSSL packages across a small distro-version matrix —
   the existing `corpus/build/openssl/**` fixtures are static `.a` archives built for the static
   analyzer (M3) and are not directly usable here; eCapture attaches to a running process using a
   loaded shared library, not a static archive. A live-attach validation set needs its own
   fixtures (a small matrix of real distro packages), separate from the static corpus.

## Recommendation

**Go.** Proceed to Phase 9 (M6) native hook-pack work on the eCapture-fork path as designed in
the merged M6 plan. Re-run Test 1 against the real Phase 0 sandbox image before relying on it
there, and give BoringSSL/GoTLS the same live-test treatment (not just source inspection) before
Phase 2 hook-pack work touches them specifically.

## Addendum (2026-09-04) — `--pid` filtering bug found while building the collector

Building `collectors/ebpf_native.py` (Phase 9's first real collector) surfaced a genuine,
reproducible bug in eCapture v2.5.2, not anticipated by this spike: **`--pid <target>` reports
zero events in keylog mode**, even against a live, correct PID, on this same kernel/build.
Confirmed independently four ways — a wrapper that `exec`s into the target after attach, a
single curl process making repeated sequential requests, `openssl s_client -reconnect`, and a
plain single curl — every `--pid`-scoped run produced zero `TLS Version:` lines, while an
unscoped control run (`--pid` omitted, i.e. all processes) produced 10/10 successful captures
under otherwise identical conditions.

Does not change the Go verdict — the underlying capability (cipher/algorithm context reachable
at the probe points) is unaffected, and this is a startup-argument bug, not a probe-point
limitation. It does change how `EbpfNativeCollector.attach` is built: it runs unscoped and
relies on the sandbox's own per-run isolation (Phase 0: one disposable sandbox per target) to
keep "every OpenSSL event on this host" equal to "every OpenSSL event this target produced",
rather than eCapture's own (currently broken) PID filter. Re-add `--pid` scoping if this is
fixed upstream, or before running this collector outside single-target sandbox isolation.
