# cbom-binary-scanner

Standalone CBOM (Cryptography Bill of Materials) scanner for compiled binaries — built to
support post-quantum cryptography (PQC) migration by prioritising detection of asymmetric
cryptography (RSA, Diffie-Hellman, DSA, ECDSA, ECDH), which quantum computers break outright,
over symmetric ciphers, which are merely weakened.

This package is developed standalone — it has no import-time or runtime dependency on any
other product — and is intended for later integration as a module elsewhere via a single
entry point (see [`docs/decisions/`](docs/decisions/) for the integration contract).

## Status

Greenfield, in active development. See [`docs/`](docs/) for the phase-wise build plan and
per-phase design docs as they land, and the two design documents this build follows:

- [`cbom-binary-scanner-architecture.md`](cbom-binary-scanner-architecture.md) — target architecture
- [`cbom-scanner-development-context.md`](cbom-scanner-development-context.md) — design rationale,
  measured ceilings, and corrections made during design (read this before re-opening any decision)

## Development

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -e ".[dev,all]"   # `all` = archives,certs,android,macho,disasm — every gate needs it
pre-commit install

ruff check .
mypy
pytest
```

Every merge is held to: `ruff check` clean, `mypy --strict` clean, and `pytest --cov`
passing a 90% branch-coverage gate. No exceptions — this is a greenfield project, so there's
no legacy code to justify a lower bar.

Install the full extras set (`.[dev,all]`, as above) before running any of these: `mypy` and
the test suite both need it. `mypy --strict` cannot resolve `lief`/`cryptography`/`pycdlib`/
`zstandard` without it, and the suite asserts against real installations rather than mocks by
design, so a `.[dev]`-only environment reports 15 type errors and 33 test failures that say
nothing about the code. The scanner itself degrades honestly without the extras — every
optional-parser call site is gated on an `*_available()` probe that emits a `*_LIB_MISSING`
coverage flag — and CI's `minimal-deps` job holds that property.

Coverage is reported as **two** numbers, not one, because the dynamic-analysis sandbox and
eBPF collector are POSIX/Linux-only and cannot execute on a Windows dev host:

| Metric | Scope | Where it gates |
|---|---|---|
| Portable-code coverage | Everything except the two Linux-only dynamic modules | `pytest` anywhere; CI `test` job |
| Linux dynamic coverage | `dynamic/orchestrator.py`, `dynamic/collectors/ebpf_native.py` (232 statements) | CI `dynamic-coverage` job, `ubuntu-latest` only |

Quoting a single blended percentage would let one hide behind the other; see
`.coveragerc.dynamic` and `[tool.coverage.run] omit` in `pyproject.toml` for the split.

## Evaluation corpus

Real compiled fixtures (multiple crypto libraries × compilers × optimisation levels,
stripped/unstripped) back every parser/detector test — see
[`corpus/README.md`](corpus/README.md) for how to build it.
