# cbom-binary-scanner: commands, layout, and using it from another project

A short orientation, read before diving into the code. Details of each part are in `docs/`
(start with `docs/pipeline.md`).

## 1. Install

```sh
python -m venv .venv
.venv/Scripts/pip install -e ".[all]"        # Windows; on Linux: .venv/bin/pip
.venv/Scripts/pip install -e ".[all,dev]"    # plus the test / lint tools
```

Core dependencies (always installed): lief, yara-python, defusedxml, tree-sitter + its
JavaScript / TypeScript / PHP / Ruby grammars. Optional extras (`all` installs the first four):

| Extra | Adds | Without it |
|---|---|---|
| `archives` | ISO, RPM, zstd readers | those containers are reported as not read |
| `certs` | certificates, keystores, YAML configs | reported as not read |
| `android` | APK / DEX analysis (androguard) | reported as not read |
| `disasm` | Capstone: constants in machine code | that tier is skipped |
| `dynamic` | Frida runtime observation (opt-in, library only) | never used unless asked |

Every missing piece shows up as a coverage flag in the report; nothing fails silently.

## 2. Commands

Two commands are installed (`pyproject.toml` `[project.scripts]`).

### `cbom-scan`: one artifact in, one CBOM out

```sh
cbom-scan app.exe                          # CycloneDX 1.7 JSON to stdout
cbom-scan app.exe -o app.cdx.json          # ... to a file
cbom-scan app.jar --format 1.6             # CycloneDX 1.6
cbom-scan app.asar --format summary        # short human-readable report
cbom-scan image.tar --format internal      # full internal document (all evidence)
cbom-scan app.zip --max-depth 3            # limit nested-archive recursion
cbom-scan app.exe -q                       # no progress on stderr
cbom-scan --preflight                      # which optional engines this host has
cbom-scan app.exe --serial-number 3f1c... --timestamp 2026-01-01T00:00:00Z   # reproducible
cbom-scan libapp.so --ghidra --ghidra-home C:/tools/ghidra_12.2 --ghidra-java "C:/Program Files/Eclipse Adoptium/jdk-21"
```

- **Accepts:** native binaries (ELF / PE / Mach-O, C/C++/Go/Rust), Java / Android / .NET,
  Python (PyInstaller, Nuitka, .pyc, .py), JavaScript / PHP / Ruby (loose files, .asar, .phar,
  .gem, Node SEA, Bun, Deno and pkg executables, esbuild / webpack bundles), certificates,
  keystores and configs, and archives and container images holding any of these (zip, tar,
  deb, rpm, ISO, OCI / Docker image tars).
- `--format`: `1.7` (default) / `1.6` (CycloneDX CBOM), `internal` (every finding with its
  evidence, call sites, parameters, reachability, coverage), `summary` (text).
- `--ghidra`: optional deep pass that reads crypto call parameters (key sizes, curves) from
  native / Go binaries. It needs Ghidra 12 and JDK 21 and takes minutes per binary.
  Bytecode and script parameters need no Ghidra.
- **Exit codes:** 0 if the scan ran (also when nothing was found), 2 if the artifact could
  not be read.

### `cbom-wizard`: interactive, writes a readable report

```sh
cbom-wizard                                # asks what to scan
cbom-wizard C:/apps/tool.exe               # report: tool.exe-crypto-report.txt
cbom-wizard C:/apps --recursive --cbom     # a folder, sub-folders too, plus CBOM JSON
cbom-wizard app.jar --summary --out report.txt
```

### Repository helper (not installed)

```sh
python scripts/scan_dir.py <input_dir> --out output001 --jobs 4 [--full]
```

This runs `cbom-scan` on every file of a folder and writes one simplified CBOM per file, plus
`summary.csv` and `index.json`. Re-running resumes.

## 3. What is the product, and what is not

The installable package is **`src/cbom_binary_scanner/` only**: the wheel is built from it
(`[tool.hatch.build.targets.wheel] packages = ["src/cbom_binary_scanner"]`). Every rule table
and data file the scanner reads at scan time lives inside it, under `_internal/params/` and
similar. Nothing else in the repository is needed to run a scan.

| Path | What it is | Part of the product? |
|---|---|---|
| `src/cbom_binary_scanner/` | the scanner | **yes** |
| `pyproject.toml`, `README.md` | packaging | **yes** (build) |
| `scripts/generate_*.py`, `compile_x1.py`, `harvest_symbols.py` | regenerate the rule tables in `src/` from `vendor/`; run by hand, checked by tests (`--check`) | maintenance |
| `vendor/` | pinned upstream sources (API definitions, docs, KBs) the generators read | maintenance (never read at scan time) |
| `tests/` | test suite and its fixtures | development |
| `docs/` | design notes, decisions, research dossiers (`docs/research/00NN-*.md`) | documentation |
| `scripts/vendor_fetch.py` | refreshes `vendor/` snapshots | maintenance |
| `scripts/negative_gate.py`, `benchmark.py`, `evaluate.py`, `scorecard.py`, `reference_recall.py`, `param_api_coverage.py`, `validate_*.py`, `localization_report.py`, `goresym_crosscheck.py`, `dump_pclntab.py` | measurement and checks | research / benchmarking |
| `crypto-bench/`, `crypto-bench.zip` | the benchmark suite (generators, ground truth, scorer, other tools' adapters) | benchmarking |
| `corpus/` | build recipes and fixtures for test binaries (Docker) | research / testing |
| `Research_Paper/` | the paper and its figures | research |
| `demo/` | demo driver (`demo/out/` is ignored) | demo |
| `experiment_optimization_do/` | an optimisation experiment (own README) | research |
| `output001/` | output of `scripts/scan_dir.py` (untracked) | scratch |
| `cbom-binary-scanner-architecture.md`, `cbom-scanner-development-context.md`, `*.drawio` | early design notes / diagrams | documentation |
| `Makefile` | lint / type / test shortcuts | development |

## 4. Using it as a module in another project

**Install it into the other project** with one of these:

```sh
pip install "cbom-binary-scanner[all] @ git+https://<host>/<org>/binary_analyzer.git@<tag-or-commit>"
pip install "C:/path/to/binary_analyzer[all]"                     # a local checkout
pip install dist/cbom_binary_scanner-0.1.0-py3-none-any.whl        # after `python -m build`
```

Pin a tag or commit. Python ≥ 3.11.

**Call it.** The supported API is what `cbom_binary_scanner/__init__.py` exports. Everything
under `_internal` may change.

```python
import logging
import tempfile
from pathlib import Path

from cbom_binary_scanner import ExtractLimits, emit_cbom, scan

result = scan(
    Path("app.exe"),
    logger=logging.getLogger("cbom"),                 # your logger
    temp_dir_factory=tempfile.TemporaryDirectory,     # where archives are unpacked
    limits=ExtractLimits(),                           # optional: extraction bounds
)
cbom = emit_cbom(result)                              # serial_number=, timestamp= for reproducible
cbom.cyclonedx_1_7      # dict: the CycloneDX 1.7 CBOM (also .cyclonedx_1_6, .internal)

result.assets           # correlated crypto assets
result.coverage         # what could not be analysed, and why
result.libraries        # libraries identified (jars, gems, native)
result.parameters       # call-site parameter reports
```

- **No side effects:** importing does nothing. The caller supplies the logger and the
  temp-directory factory (`_internal/ports.py`). A scan never touches the network.
- **Host capabilities:** `get_host_capabilities_manifest()` tells which optional engines are
  installed, the same as `cbom-scan --preflight`.
- **Another language or a service:** run `cbom-scan <file> -o out.json` as a subprocess and
  read the JSON (exit code 2 means the artifact could not be read).
- **Ghidra pass:** available from the CLI (`--ghidra`). The library `scan()` does not run it.

## 5. Checking a change

```sh
.venv/Scripts/python -m pytest -q -p no:cacheprovider --no-cov   # about 10 minutes
.venv/Scripts/python -m ruff check src scripts tests
.venv/Scripts/python -m mypy src/cbom_binary_scanner
.venv/Scripts/python scripts/negative_gate.py --jobs 8           # needs crypto-bench/
```
