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
pip install -e ".[dev]"
pre-commit install

ruff check .
mypy
pytest
```

Every merge is held to: `ruff check` clean, `mypy --strict` clean, and `pytest --cov`
passing a 90% branch-coverage gate. No exceptions — this is a greenfield project, so there's
no legacy code to justify a lower bar.

## Evaluation corpus

Real compiled fixtures (multiple crypto libraries × compilers × optimisation levels,
stripped/unstripped) back every parser/detector test — see
[`corpus/README.md`](corpus/README.md) for how to build it.
