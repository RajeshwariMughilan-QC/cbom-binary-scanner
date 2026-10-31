# cbom-binary-scanner

Standalone CBOM (Cryptography Bill of Materials) scanner for compiled binaries — built to
support post-quantum cryptography (PQC) migration by prioritising detection of asymmetric
cryptography (RSA, Diffie-Hellman, DSA, ECDSA, ECDH), which quantum computers break outright,
over symmetric ciphers, which are merely weakened.

This package is developed standalone — it has no import-time or runtime dependency on any
other product — and is intended for later integration as a module elsewhere via a single
entry point (see [`docs/decisions/`](docs/decisions/) for the integration contract).

## Status

Working scanner, in active development. It takes one file and reports the cryptography it
contains as a CycloneDX CBOM (1.7 by default, 1.6 on request), with the evidence, confidence
and source behind every finding. See [`docs/`](docs/) for design docs, research dossiers
(`docs/research/`) and decision records, and the two design documents this build follows:

- [`cbom-binary-scanner-architecture.md`](cbom-binary-scanner-architecture.md) — target architecture
- [`cbom-scanner-development-context.md`](cbom-scanner-development-context.md) — design rationale,
  measured ceilings, and corrections made during design (read this before re-opening any decision)

## Running the scanner

```bash
cbom-scan path/to/file                       # CycloneDX 1.7 CBOM on stdout
cbom-scan path/to/file --format summary      # short human-readable report
cbom-scan path/to/file -o result.cdx.json    # write to a file
cbom-scan path/to/file --format 1.6          # older CycloneDX; `internal` keeps all evidence
cbom-scan --preflight                        # which optional engines this machine has
cbom-wizard                                  # interactive: asks what to scan, writes a text report
```

Without the console scripts on `PATH`, use `python -m cbom_binary_scanner._internal.cli`.
Run these inside the project's virtual environment (see Development below), not a global
Python.

## Input coverage

| Input | Support | Notes |
|---|---|---|
| ELF (`.so`, executables, `.a` archives) | Full | symbols, constant tables, constants carried in instructions, function boundaries from unwind tables, OID tables, library and version attribution; works on stripped builds |
| PE (EXE, DLL) | Full | imports, version resource, Windows CNG algorithm identifiers, constants |
| Mach-O (including fat binaries) | Parsed | tested on one cross-compiled fixture; Apple crypto APIs are not modelled |
| Go binaries | Full | build info and `pclntab` symbol recovery (Go 1.15 only partial) |
| Rust, GraalVM native-image | Native path | detected by marker strings only |
| WebAssembly | Routed to native | little tested |
| Java `.class` / `.jar` / `.war` | Full | key size, curve, mode, padding and hash extracted |
| Android DEX / APK | Full | same parameters as Java, plus `KeyGenParameterSpec` |
| .NET assemblies | Full | IL analysis with parameters and method names |
| Archives, packages, container images | Full | zip, tar, `.deb`, `.rpm`; image layers merged to the final filesystem |
| Configuration files | Full | nginx, Apache mod_ssl, HAProxy, `sshd_config` / `ssh_config` (with `Match`/`Host` scope), OpenSSL, `java.security`, Spring, Android network security config; every weakness flag cites a source |
| Keys, certificates, keystores | Full | X.509, PKCS#12, JKS, OpenSSH keys, PEM/DER keys |
| UPX-packed binaries | Unpacked and rescanned | other packers and protectors are detected, not unpacked |

**Not supported** (and why): Android ODEX (no reliable magic number, no fixtures); PyArmor,
MPRESS and VM protectors; obfuscated or string-encrypted managed code; custom crypto whose
constants are generated at run time; Python bytecode and frozen executables; raw firmware
images beyond what the optional `unblob` extractor handles; RISC-V and MIPS disassembly;
Windows CAPI `CALG_*` algorithm identifiers (no licence-clean source); whether a linked
algorithm is actually *called* (usage, as opposed to presence); live TLS/SSH servers.
Remaining work and its priorities are in
[`docs/plans/coverage-leadership-roadmap.md`](docs/plans/coverage-leadership-roadmap.md).

## Latest results

Frozen benchmark of 51 inputs, rebuilt by script
([`corpus/benchmark/`](corpus/benchmark/), numbers in
[`docs/scorecard/benchmark.json`](docs/scorecard/benchmark.json)):

| Category | Recall | Junk names | False library attributions |
|---|---|---|---|
| Native, unstripped | 488 / 497 (98.2%) | 2 | 0 |
| Native, stripped | 95 / 99 (96.0%) | 0 | 0 |
| Java / Android / .NET | 56 / 60 (93.3%) | 2 | 0 |
| Configuration files | 51 / 57 (89.5%) | 0 | 0 |

Every name the scanner can emit carries a quantum-risk verdict with its source (0 unclassified
on the benchmark). Reproduce with `python scripts/scorecard.py --benchmark`.

Read these numbers with care: the native ground truth is an independent analyst's, but the
managed and configuration ground truth was written from the fixtures' own source, so it is
not blind. The benchmark is made of our own builds, so it is not evidence about arbitrary
real-world software; an external, tool-neutral benchmark is the next step.

## Development

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -e ".[dev,all]"   # `all` = archives,certs,android,disasm — every gate needs it
pre-commit install

ruff check .
ruff format --check .
mypy
pytest              # about 2650 tests; needs the corpus builds for the full set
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
