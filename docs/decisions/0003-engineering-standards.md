# ADR 0003 — Engineering standards and Phase 0 scope decisions

**Date:** 2026-08-27
**Status:** Accepted

## Decisions

| Area | Decision | Why |
|---|---|---|
| Package name | `cbom_binary_scanner` (import), `cbom-binary-scanner` (distribution) | Matches the naming already used across the architecture docs; no collision risk. |
| CI | GitHub Actions, three jobs (lint/typecheck/test), workflow committed even though no remote is configured yet | Runs the moment a remote exists; no rework needed later. |
| Typing | `mypy --strict` on all of `src/` and `tests/`, from the first commit | The correlator (Phase 6) depends on every producer module's output shape being exactly right — schema mismatches must fail at type-check time, not at runtime in front of a customer. |
| Coverage | `pytest-cov --cov-branch --cov-fail-under=90`, enforced globally, no per-module carve-outs | Greenfield project — there is no legacy code to justify a lower number, so the gate is real from day one rather than aspirational. |
| Lint/format | `ruff` (lint + format), zero-warning policy, `S` (bandit-equivalent) rules enabled since every parser here handles hostile input by design | Single fast tool covering both lint and format; the security rule subset is directly relevant given "all input is hostile" is a stated design principle. |
| Package layout | `src/` layout | Prevents accidentally testing against an implicitly-importable repo-root copy instead of the installed package. |
| Build backend | `hatchling` | No compiled extensions needed; simplest correct choice for a pure-Python package. |
| Python floor | 3.11 | One version of headroom below the 3.12 installed locally, without chasing bleeding-edge stdlib features unnecessarily. |

## Phase 0 evaluation corpus — OLLVM deferred to Phase 0b

The full corpus spec (5 crypto libraries x 2 compilers x 4 optimisation levels x
stripped/unstripped x OLLVM-obfuscated x XOR-obfuscated-constants x Kotlin fixtures)
includes OLLVM, which requires building a patched LLVM/Clang toolchain from source — real
hours of one-time build time, not a package install, and this machine has neither `gcc`
nor `clang` on the host (confirmed: `where gcc clang` → not found). Docker Desktop and
WSL2 (Ubuntu) are both available, so the corpus build runs inside a container rather than
requiring host toolchains — this keeps `make corpus` reproducible regardless of host OS.

**Decision:** Phase 0 ships the corpus without OLLVM variants — clean + stripped builds,
2 compilers x 4 optimisation levels, plus Kotlin fixtures (still real, still scripted).
OLLVM-obfuscated variants become Phase 0b, run once Phase 3/4 actually need them (N3's
measured ceiling under light obfuscation is already known from published research — see
`cbom-scanner-development-context.md` §3 — so OLLVM fixtures mainly matter for validating
N4-N6, which are gated on Phase 8 spikes regardless).

## Corpus library selection

Proposed and accepted: OpenSSL, mbedTLS, BoringSSL, libsodium, wolfSSL. Rationale: covers
the dominant TLS/crypto libraries most compiled artifacts actually link against, includes
both a reference-style implementation (mbedTLS) and a constant-time/security-hardened
style (libsodium) so the bignum materializer (Phase 4) is tested against genuinely
different storage conventions, not five variations on the same codebase.
