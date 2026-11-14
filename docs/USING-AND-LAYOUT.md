# cbom-binary-scanner: a beginner's guide

The scanner takes a file you ship (an `.exe`, a `.jar`, an app package, a container image, …)
and lists the cryptography inside it: which algorithms, with which key sizes / modes / curves
where it can tell, and where each was found. The result is a **CBOM** (Cryptography Bill of
Materials) in the CycloneDX format, or a short text report.

Sections:
1. [Install on a new machine](#1-install-on-a-new-machine)
2. [Try it in five minutes](#2-try-it-in-five-minutes)
3. [All commands and options](#3-all-commands-and-options)
4. [What it can scan (coverage)](#4-what-it-can-scan-coverage)
5. [Reading the output](#5-reading-the-output)
6. [What in this repository is the product](#6-what-in-this-repository-is-the-product)
7. [Using it from another project](#7-using-it-from-another-project)
8. [Checking a change (developers)](#8-checking-a-change-developers)

---

## 1. Install on a new machine

**You need:** Python 3.11 or newer, git, and about 500 MB of disk. It works on Windows and
Linux (macOS should work but is not tested here). No compiler and no internet access is needed
at scan time.

Check Python first:

```sh
python --version        # must say 3.11 or higher  (on Linux it may be `python3`)
```

**Windows (PowerShell or Git Bash):**

```sh
git clone <repository-url> binary_analyzer
cd binary_analyzer
python -m venv .venv
.venv\Scripts\pip install -e ".[all]"
.venv\Scripts\cbom-scan --preflight
```

**Linux:**

```sh
git clone <repository-url> binary_analyzer
cd binary_analyzer
python3 -m venv .venv
.venv/bin/pip install -e ".[all]"
.venv/bin/cbom-scan --preflight
```

`--preflight` prints which engines are installed. With `.[all]` it should say
`"all_extras_available": true`.

To avoid typing the `.venv/...` prefix, activate the environment once per terminal:
`.venv\Scripts\activate` (Windows) or `source .venv/bin/activate` (Linux). After that, plain
`cbom-scan` and `cbom-wizard` work. The examples below assume it is active.

**What the extras are** (`.[all]` installs the first four; leave one out and that input type
is reported as "not read" instead of failing):

| Extra | Adds |
|---|---|
| `archives` | ISO, RPM and zstd containers |
| `certs` | certificates, Java keystores, YAML configs |
| `android` | Android APK / DEX |
| `disasm` | reading constants out of machine code (Capstone) |
| `dynamic` | runtime observation with Frida (library use only, opt-in) |
| `dev` | tests and linters (developers) |

**Optional deep pass (`--ghidra`).** This reads crypto call parameters (key sizes, curves)
out of native C/C++ and Go binaries. It needs Ghidra 12 and a Java 21 JDK installed
separately, and takes minutes per binary. Everything else works without it.

---

## 2. Try it in five minutes

The repository contains small test files you can scan right away. Run these from the
repository folder:

```sh
# A short text report for a native Linux program that uses OpenSSL
cbom-scan --format summary tests/fixtures/native/openssl_tls_x86_64

# A .NET assembly
cbom-scan --format summary tests/fixtures/managed/dotnet_dll/CryptoIl.dll

# A Java class file
cbom-scan --format summary tests/fixtures/managed/java_classes/CryptoUsage.class

# A certificate
cbom-scan --format summary tests/fixtures/artifact_config/lets_encrypt_r10_intermediate.pem

# JavaScript: a plain file, then the same app packed as an Electron .asar
cbom-scan --format summary tests/fixtures/scripts/node/app/main.js
cbom-scan --format summary tests/fixtures/scripts/node/app.asar

# PHP .phar and Ruby .gem packages
cbom-scan --format summary tests/fixtures/scripts/php/app.phar
cbom-scan --format summary tests/fixtures/scripts/ruby/vault-1.0.0.gem

# The full CBOM, saved to a file
cbom-scan tests/fixtures/scripts/node/app.asar -o asar.cdx.json

# Everything the scanner found, with evidence (the most detailed output)
cbom-scan --format internal tests/fixtures/scripts/node/app.asar -o asar.internal.json

# The interactive wizard: asks what to scan, writes a text report
cbom-wizard
```

Then scan your own file: `cbom-scan --format summary C:\path\to\your\program.exe`.

---

## 3. All commands and options

### `cbom-scan <file>`: scan one file

| Option | What it does |
|---|---|
| *(none)* | print the CycloneDX 1.7 CBOM (JSON) |
| `-o FILE` | write the output to `FILE` instead of the screen |
| `--format summary` | short readable report |
| `--format internal` | full detail: every finding, its evidence, call sites, parameters, reachability, what was not analysed |
| `--format 1.6` / `1.7` | CycloneDX version (1.7 is the default) |
| `--max-depth N` | how deep to open archives inside archives |
| `-q` | no progress messages |
| `--preflight` | show installed engines and exit (no file needed) |
| `--serial-number UUID --timestamp ISO` | fixed values, for identical output on every run |
| `--ghidra` (+ `--ghidra-home`, `--ghidra-java`, `--ghidra-timeout`) | the optional deep pass (section 1) |

Exit codes: **0** means the scan ran, also when nothing was found. **2** means the file could
not be read.

### `cbom-wizard [file-or-folder]`: guided scan with a text report

| Option | What it does |
|---|---|
| *(no target)* | asks you what to scan |
| `--recursive` | for a folder: include sub-folders |
| `--cbom` | also save the CycloneDX CBOM JSON |
| `--summary` | short report (no locations / notes) |
| `--out FILE` | report path (default `<target>-crypto-report.txt`) |

### Scan a whole folder (repository script, not installed)

```sh
python scripts/scan_dir.py C:\some\folder --out output001 --jobs 4
```

This writes one small CBOM per file, plus `summary.csv` (one row per finding) and
`index.json`. Re-running it continues where it stopped.

---

## 4. What it can scan (coverage)

### Input types

| You give it | Examples |
|---|---|
| Native programs and libraries | `.exe`, `.dll`, `.so`, `.dylib`, static `.a` / `.o`, ELF / PE / Mach-O |
| Java / Android | `.class`, `.jar`, `.war`, `.ear`, `.apk`, `.dex` |
| .NET | `.dll` / `.exe` assemblies, single-file bundles |
| Python | `.py`, `.pyc`, PyInstaller and Nuitka executables |
| JavaScript / TypeScript | `.js` / `.mjs` / `.ts` files, Electron `.asar`, Node single-executable apps, Bun / Deno / `pkg` executables, esbuild / webpack bundles |
| PHP | `.php` files, `.phar` archives |
| Ruby | `.rb` files, `.gem` packages |
| Certificates, keys, configs | `.pem` / `.crt` / `.der`, `.p12` / `.pfx`, `.jks`, SSH keys, TLS server configs (nginx, Apache, …), Android network-security config |
| Containers and archives | `.zip`, `.tar`, `.tar.gz`, `.deb`, `.rpm`, `.iso`, Docker / OCI image tars, nested in each other |

### Languages: what is read and how deep

| Language / platform | What it finds | Parameters (key size, mode, curve, …) |
|---|---|---|
| C / C++ | algorithms from symbols, constants, strings, linked libraries (OpenSSL, BoringSSL, libsodium, mbedTLS, Windows CNG / CryptoAPI, NSS, liboqs, Botan, Qt, s2n, …) | with `--ghidra` |
| Go | standard library and common crypto modules, from Go's own metadata | with `--ghidra` |
| Rust | linked crypto crates and constants (call-site parameters are planned for v2) | no |
| Java / Kotlin / Android | JCA / JCE calls, BouncyCastle, Tink, jose4j, Nimbus, Jasypt, … | yes, from bytecode |
| .NET (C#, VB, F#) | System.Security.Cryptography, BouncyCastle, NSec, libsodium wrappers, … | yes, from bytecode |
| Python | hashlib, cryptography, PyCryptodome, PyJWT, … | yes, from bytecode / source |
| JavaScript / TypeScript | Node crypto / tls, WebCrypto, jsonwebtoken, jose, crypto-js, node-forge, bcrypt, argon2 | yes, from source |
| PHP | openssl_*, hash, password_hash, sodium_*, phpseclib, php-jwt | yes, from source |
| Ruby | OpenSSL, Digest, ruby-jwt, bcrypt, rbnacl | yes, from source |
| Certificates / TLS configs | key type and size, signature algorithm, validity, TLS versions and cipher suites | yes |

### CPU architectures (native code)

- **Binary formats:** ELF (Linux), PE (Windows) and Mach-O (macOS) are all read.
- **Machine-code reading:** x86, x86-64, 32-bit ARM and ARM64.
- **Architecture-independent evidence:** symbols, strings, embedded tables and Go metadata are
  found on any architecture (MIPS, PowerPC, …), but without machine-code constant reading.
- **Tested corpus:** x86-64, i686, armv7 and aarch64, with GCC, Clang and MSVC builds.

### What it does not do

- **Not read, and reported as such:** V8 bytecode-only `pkg` files, source code in languages it
  does not read (for example C files shipped inside a gem), encrypted or packed binaries it
  cannot open.
- **v2:** Rust and Apple-specific call-site parameters.
- **No guessing:** when something cannot be analysed, the output says so in its coverage
  section instead of guessing.

---

## 5. Reading the output

- **`--format summary`:** the files scanned, the crypto assets found (grouped by confidence),
  call-site parameters per file, and "coverage flags": what could not be analysed.
- **CycloneDX (default):** each algorithm, certificate or protocol is a `cryptographic-asset`
  component. `cryptoProperties.algorithmProperties` holds the primitive, mode and key size
  (`parameterSetIdentifier`). Evidence and locations are in properties.
- **`--format internal`:** the most detailed view. For each component:
  - `occurrences`: where it was found and how;
  - `call_sites`: the function, the API called, the parameters read there, and whether that
    code is reachable (`reached`: yes / no / unknown, with the path);
  - `coverage`: everything not analysed.

> **Known issue (open, not yet fixed).** The same algorithm can appear under more than one
> name when different analyses report it (for example `3des` and `TripleDES`, or `aes-cbc`
> next to `AES` with mode `cbc`). Component names also do not include the mode. Read the
> `mode` field to tell AES-CBC from AES-GCM.

---

## 6. What in this repository is the product

The installable package is **`src/cbom_binary_scanner/` only**: the wheel is built from it
(`[tool.hatch.build.targets.wheel]` in `pyproject.toml`). Every rule table and data file a scan
uses is inside it. Nothing else is needed to run a scan.

| Path | What it is | Part of the product? |
|---|---|---|
| `src/cbom_binary_scanner/` | the scanner | **yes** |
| `pyproject.toml`, `README.md` | packaging | **yes** (build) |
| `scripts/generate_*.py`, `compile_x1.py`, `harvest_symbols.py` | rebuild the rule tables in `src/` from `vendor/`; run by hand, checked by tests | maintenance |
| `vendor/` | pinned upstream sources (API definitions, docs, knowledge bases) the generators read | maintenance (never read during a scan) |
| `scripts/vendor_fetch.py` | refreshes `vendor/` | maintenance |
| `tests/` | the test suite and its sample files | development |
| `Makefile` | lint / type / test shortcuts | development |
| `docs/` | design notes, decisions, research dossiers (`docs/research/00NN-*.md`) | documentation |
| `cbom-binary-scanner-architecture.md`, `cbom-scanner-development-context.md`, `*.drawio` | early design notes and diagrams | documentation |
| `scripts/negative_gate.py`, `benchmark.py`, `evaluate.py`, `scorecard.py`, `reference_recall.py`, `param_api_coverage.py`, `validate_*.py`, `localization_report.py`, `goresym_crosscheck.py`, `dump_pclntab.py` | measurement and checks | research / benchmarking |
| `crypto-bench/`, `crypto-bench.zip` | the benchmark suite (generated test programs, ground truth, scorer, adapters for other tools) | benchmarking |
| `corpus/` | build recipes for test binaries (Docker) | research / testing |
| `Research_Paper/` | the paper and its figures | research |
| `experiment_optimization_do/` | an optimisation experiment | research |
| `demo/` | demo driver (`demo/out/` is ignored) | demo |
| `output001/` | output of `scripts/scan_dir.py` (untracked) | scratch |

---

## 7. Using it from another project

**Install it into the other project** with one of these:

```sh
pip install "cbom-binary-scanner[all] @ git+<repository-url>@<tag-or-commit>"
pip install "C:/path/to/binary_analyzer[all]"                  # from a local checkout
pip install dist/cbom_binary_scanner-0.1.0-py3-none-any.whl     # after `python -m build`
```

Pin a tag or a commit, so an update never changes results by surprise.

**Call it from Python.** Only what `cbom_binary_scanner/__init__.py` exports is the supported
API. Everything under `_internal` may change.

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
cbom = emit_cbom(result)                              # serial_number=, timestamp= for repeatable output
cbom.cyclonedx_1_7      # dict: the CBOM (also .cyclonedx_1_6, .internal)

result.assets           # the crypto findings
result.coverage         # what could not be analysed, and why
result.libraries        # libraries identified
result.parameters       # call-site parameter reports
```

- **No side effects:** importing does nothing. You pass in the logger and the temp-folder
  factory. A scan never uses the network.
- **Host capabilities:** `get_host_capabilities_manifest()` gives the same information as
  `cbom-scan --preflight`.
- **Not a Python project?** Run `cbom-scan <file> -o out.json` as a subprocess and read the
  JSON. Exit code 2 means the file could not be read.
- **Ghidra pass:** the library `scan()` does not run it. Use the CLI's `--ghidra`.

---

## 8. Checking a change (developers)

```sh
pip install -e ".[all,dev]"
python -m pytest -q -p no:cacheprovider --no-cov    # the full suite, about 10 minutes
python -m ruff check src scripts tests
python -m mypy src/cbom_binary_scanner
python scripts/negative_gate.py --jobs 8            # false-positive gate (needs crypto-bench/)
```
