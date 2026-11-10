# 0024 -- integration notes (phase 1: bytecode reader, PyInstaller reader)

**Written:** 2026-11-09. Companion to `0024-python-scripts-bytecode-pyinstaller-nuitka.md`.
Phase 1 created new files only (see section 4); everything that touches an existing file is
written here as a proposed change, to be applied after the other workstream's uncommitted
changes in the shared files are committed.

## 1. Installs the measurement plan needs (for approval -- nothing installed yet)

State found 2026-11-09 (read only):

- **WSL Ubuntu 24.04.3**: system `python3` 3.12.3; no `python3.8`-`3.11`, `3.13`, `3.14`; no
  `uv`; `cmake` 3.28.3, `gcc` 13.3.0, `ninja` 1.11.1, `patchelf` 0.18.0, `git` 2.43.0 present;
  `ccache` missing. `/root/bpy` venv (3.12): cryptography 43.0.3, pycryptodome 3.21.0,
  PyInstaller 6.11.1, pyinstaller-hooks-contrib 2026.8, Nuitka 2.5.1, ordered-set 4.1.0,
  zstandard 0.25.0. Disk: 194 GB free on `/`.
- **Windows host**: python.org CPython 3.8, 3.9, 3.10, 3.11 (per user,
  `%LOCALAPPDATA%\Programs\Python\Python3xx`) and 3.12 (`C:\Program Files\Python312`); no 3.13,
  3.14; no `uv`. **C: has about 9 GB free** -- Nuitka's MinGW download and the per-version venvs
  below need about 3-4 GB; worth freeing space first or pointing `NUITKA_CACHE_DIR` and the
  venvs at `E:`.

Versions: "newest" means the newest release that supports that interpreter on the install day;
the build script records each venv's `pip freeze` next to the artifacts, so the corpus is
reproducible whatever the day.

### 1.1 WSL Ubuntu (run as root: `wsl -d Ubuntu -u root -- bash /mnt/.../install.sh`)

| # | What | Command | Size (approx.) | Licence |
|---|---|---|---|---|
| W1 | `uv` (standalone installer, pinned) | `curl -LsSf https://astral.sh/uv/<ver>/install.sh \| sh`, `<ver>` = the release current on the install day, recorded | 40 MB | MIT / Apache-2.0 |
| W2 | CPython 3.8-3.14 (python-build-standalone) | `uv python install 3.8 3.9 3.10 3.11 3.12 3.13 3.14` | 7 x 30-45 MB download, ~1.1 GB installed | PSF-2.0 |
| W3 | one venv per version under `/root/pyc/<ver>` | `uv venv --python 3.X /root/pyc/3.X` | ~20 MB each before packages | -- |
| W4 | crypto libraries, newest each version supports | `uv pip install --python /root/pyc/3.X cryptography pycryptodome pycryptodomex pynacl pyopenssl bcrypt argon2-cffi pyjwt python-jose authlib passlib ecdsa rsa` (+ `tink` where a wheel exists: 3.9-3.13 at last check) | 60-90 MB per venv | Apache-2.0 / BSD / MIT (dossier section 1) |
| W5 | PyInstaller 6.x per venv | `uv pip install --python /root/pyc/3.X "pyinstaller>=6.11"` (3.14 needs the first 6.x release that lists 3.14; confirm on the day) | ~15 MB per venv | GPL-2.0+ with bootloader exception (we only run it) |
| W6 | PyInstaller 5.13.2 once, for an encrypted-PYZ sample | `uv venv --python 3.11 /root/pyc/pi5 && uv pip install --python /root/pyc/pi5 "pyinstaller==5.13.2" "tinyaes"` | ~20 MB | as W5; tinyaes MIT |
| W7 | Nuitka 2.x in the 3.10, 3.12, 3.13 venvs | `uv pip install --python /root/pyc/3.X "nuitka>=2.5" zstandard ordered-set` | ~25 MB per venv | Apache-2.0 (runtime exception) -- we only run it |
| W8 | `ccache` (optional, speeds Nuitka rebuilds) | `apt-get install -y ccache` | 2 MB | GPL-3.0 (a tool, not linked) |
| W9 | liboqs + liboqs-python (p09 oqs programs) | `git clone --depth 1 --branch <rel> https://github.com/open-quantum-safe/liboqs /root/src/liboqs && cmake -S /root/src/liboqs -B /root/src/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=/usr/local && ninja -C /root/src/liboqs/build install`; then `uv pip install --python /root/pyc/3.X liboqs-python==<rel>` (`<rel>` = newest liboqs release that has a matching liboqs-python; recorded) | 60 MB source + build | MIT |
| W10 | (oracle for section 5.2, no install) each venv's own `compileall` + `dis` over its stdlib | -- | -- | -- |

Older lines for the reader cross-check (3.0-3.7) are **not** proposed as installs; the plan
uses fetched pycs (CPython test-suite samples, python-build-standalone archives where they
exist). If wanted later: `uv python install 3.7` exists (python-build-standalone), older does not.

### 1.2 Windows host (PE subset: PyInstaller 3.12 / 3.13, Nuitka 3.12)

| # | What | Command | Size | Notes |
|---|---|---|---|---|
| H1 | CPython 3.13 (python.org installer, per user) | `winget install --id Python.Python.3.13 --scope user` | 30 MB download, ~110 MB | 3.12 is already installed |
| H2 | venvs on E: | `py -3.12 -m venv E:\pyc\312` and `py -3.13 -m venv E:\pyc\313` | ~25 MB each | keeps C: free |
| H3 | libraries + PyInstaller | `E:\pyc\31X\Scripts\pip install pyinstaller cryptography pycryptodome pycryptodomex pynacl pyopenssl bcrypt argon2-cffi pyjwt` | ~100 MB per venv | |
| H4 | Nuitka in the 3.12 venv | `E:\pyc\312\Scripts\pip install nuitka zstandard ordered-set` | 25 MB | first build downloads MinGW64 (~350 MB) and ccache into `NUITKA_CACHE_DIR` (set it to `E:\nuitka-cache`) |
| H5 | (optional) CPython 3.14 for Windows | `winget install --id Python.Python.3.14 --scope user` | ~110 MB | only if 3.14 PE samples are wanted |

Mach-O: none (decision 6: fetched real builds only).

**Question for the user:** approve W1-W9 and H1-H4 (H5 optional)? And: CPython **3.15.2 is
released** (pinned tag found 2026-11-09; final magic 3666). Phase 1 generates its opcode table
and recognises its magic but decodes only 3.0-3.14 (decision 3). Add 3.15 to the decoded and
corpus versions (`uv python install 3.15` in W2)?

## 2. CPython inputs: pins and licence

`scripts/generate_python_tables.py --fetch DIR` downloads exactly these files
(raw.githubusercontent.com, python/cpython) into `DIR/<ref>/<path>`; phase 1 used the session
scratch directory, nothing was vendored.

| ref | files |
|---|---|
| `v3.0.1`, `v3.1.5`, `v3.2.6`, `v3.3.7`, `v3.4.10`, `v3.5.10`, `v3.6.15`, `v3.7.17`, `v3.8.20`, `v3.9.25`, `v3.10.22`, `v3.11.18`, `v3.12.16` (last release of each line, `git ls-remote` 2026-11-09) | `Lib/opcode.py`, `Include/opcode.h` |
| `v3.13.18`, `v3.14.10`, `v3.15.2` | `Lib/opcode.py`, `Lib/_opcode_metadata.py`, `Include/internal/pycore_opcode_metadata.h` |
| `v3.12.16` | `Lib/importlib/_bootstrap_external.py` (magic history to 3.12) |
| main @ `3dee86d70560329437c2e774a1a89a3c57b14119` (3.16a1, 2026-11-09) | `Include/internal/pycore_magic_number.h` (history to 3.16a1), `LICENSE` |

**Licence:** PSF-2.0 (`LICENSE`, "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2"; the same file
grants Zero-Clause BSD for code in the documentation, not used). Read 2026-11-09 at the pinned
main commit. The generator reads the opcode modules with `ast` and the headers with regular
expressions; nothing fetched is executed. Where both history files list a magic number they
must agree (they do).

## 3. What phase 1 built and measured

Package `src/cbom_binary_scanner/_internal/python/` (new):

| module | what |
|---|---|
| `tables_generated.py` | generated: magic -> version (1.5 to 3.16a1), per-line opcode name / number / argument kinds / inline caches, 3.11+ specialised instructions -> base |
| `magic.py` | classify a pyc head: decoded (3.0-3.14) / recognised (3.15, 3.16) / Python 2 (unsupported) |
| `opcodes.py` | per-version table object over the generated data |
| `marshal_reader.py` | own bounds-checked marshal reader, every 3.x code-object layout; depth (200), object (2M), long (4096 digits), input (256 MiB) limits; back-references to unfinished containers rejected |
| `pyc.py` | 8 / 12 / 16-byte headers, PEP 552 flags (hash-based, check_source) |
| `disasm.py` | instructions per version (3.0-3.5 variable length, wordcode, `EXTENDED_ARG`, 3.11+ caches), jump targets, line numbers (lnotab, 3.10 line table, 3.11+ location table) |
| `facts.py` | call facts in the `jvm_facts` / `cil_facts` shape plus `kwargs`, `line`, `module`; `kind: "store"` facts for attribute stores |
| `pyinstaller.py` | CArchive (88- and 24-byte cookies, searched from the end and validated) + PYZ (list or dict TOC), zlib capped at the declared size and 512 MiB; yields module pycs (build magic prepended) and `b` / `x` files; unreadable / encrypted entries recorded as problems |
| `errors.py` | `PythonFormatError`, `UnsupportedPythonVersion` |

Independent oracle (dossier section 5.2, ahead of the corpus): every `.py` of each interpreter's
own standard library (tests excluded), compiled by that interpreter, read by our reader from its
own `marshal.dumps`, compared instruction for instruction with its own `dis` (offset, opname,
argument, resolved name) and line for line with `co_lines()` / `findlinestarts`:

| CPython (Windows host) | files | code objects | instructions | disagreements |
|---|--:|--:|--:|--:|
| 3.8 | 833 | 22,918 | 937,469 | 0 |
| 3.9 | 841 | 23,350 | 958,936 | 0 |
| 3.10 | 848 | 23,804 | 1,005,001 | 0 |
| 3.11 | 867 | 24,166 | 1,116,988 | 0 |
| 3.12 | 755 | 21,218 | 917,259 | 0 |

3.12 also compares every constant. 3.0-3.7 and 3.13-3.14 are covered only by hand-assembled
unit tests until the interpreters in section 1 exist; this table is extended then.

Tests `tests/_internal/python/` (new, 293): host `marshal` / `dis` cross-checks, the other
interpreters on PATH (skipped when absent), every version's call shapes hand-assembled from the
generated tables, malformed input (every truncation of a real code object, huge sizes, deep
nesting, bad references, bad UTF-8, unnormalised longs, corrupt TOCs, zlib bombs), a PyInstaller
archive built from the layout, and a provenance test (no `marshal` / `dis` / GPL-family import,
no `exec` / `eval` / `compile` in the package). Coverage of the package: 99-100 % per module,
branches included. ruff, ruff format, mypy (strict): clean.

## 4. Proposed changes to existing files (not applied: the shared files have uncommitted work)

### 4.1 `scripts/vendor_fetch.py`: vendor the CPython inputs

Add after `_openssl_header_files()`:

```python
# CPython's opcode tables and magic-number history (dossier 0024): the last release of every 3.x
# line, plus main for the newest magic numbers. PSF-2.0. Read by
# scripts/generate_python_tables.py with `ast` / regular expressions only.
_CPYTHON_TAGS = (
    "v3.0.1", "v3.1.5", "v3.2.6", "v3.3.7", "v3.4.10", "v3.5.10", "v3.6.15", "v3.7.17",
    "v3.8.20", "v3.9.25", "v3.10.22", "v3.11.18", "v3.12.16", "v3.13.18", "v3.14.10", "v3.15.2",
)  # fmt: skip
_CPYTHON_MAIN = "3dee86d70560329437c2e774a1a89a3c57b14119"


def _cpython_table_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com/python/cpython"
    out = []
    for tag in _CPYTHON_TAGS:
        minor = int(tag.split(".")[1])
        paths = (
            ("Lib/opcode.py", "Lib/_opcode_metadata.py",
             "Include/internal/pycore_opcode_metadata.h")
            if minor >= 13
            else ("Lib/opcode.py", "Include/opcode.h")
        )  # fmt: skip
        out += [(f"{tag}/{p}", f"{raw}/{tag}/{p}") for p in paths]
    out.append(
        ("v3.12.16/Lib/importlib/_bootstrap_external.py",
         f"{raw}/v3.12.16/Lib/importlib/_bootstrap_external.py")
    )  # fmt: skip
    for p in ("Include/internal/pycore_magic_number.h", "LICENSE"):
        out.append((f"{_CPYTHON_MAIN}/{p}", f"{raw}/{_CPYTHON_MAIN}/{p}"))
    return tuple(out)
```

and to the source list:

```python
    Source(
        name="cpython-bytecode-tables",
        license_note="PSF-2.0 (LICENSE at the pinned main commit)",
        why=(
            "Dossier 0024: every CPython 3.x line's opcode numbers, argument kinds, inline cache "
            "sizes and the full pyc magic-number history, for the scanner's own bytecode reader. "
            "Read by scripts/generate_python_tables.py; the scanner never parses these files."
        ),
        files=_cpython_table_files(),
    )
```

The generator already looks for `vendor/cpython-bytecode-tables/<date>/<ref>/<path>` (newest
date), and `test_generated_file_is_current_when_sources_are_present` stops skipping once it is
there. The layout is the one `--fetch` writes, so the scratch copy and the vendored copy are
interchangeable.

### 4.2 `Makefile` (`generated:`) and `.github/workflows/ci.yml` (generated job)

```make
	python scripts/generate_python_tables.py --check
```

```yaml
      - run: python scripts/generate_python_tables.py --check
```

Only after 4.1 is vendored; before that the script exits 2.

### 4.3 `docs/research/0024-python-scripts-bytecode-pyinstaller-nuitka.md`

- Section 4 names `managed/pyc.py`, `managed/py_marshal.py`, `managed/py_disasm.py`,
  `managed/py_facts.py`, `managed/py_tables_generated.py`, `ingest/pyinstaller.py` and
  `scripts/generate_python_bytecode_tables.py`. Phase 1 put them in their own package, as
  briefed: `python/pyc.py`, `python/marshal_reader.py`, `python/disasm.py`, `python/facts.py`,
  `python/tables_generated.py`, `python/pyinstaller.py` and `scripts/generate_python_tables.py`.
  `py_flow.py` is folded into `facts.py` (the stack simulation is the fact walker).
- Section 5.2: add the table in section 3 above as the first measured number.
- Status line: "phase 1 (bytecode reader, PyInstaller reader) done 2026-11-09; routing, rules,
  schema, Nuitka next".

### 4.4 Later phases (not started, per the brief)

Nuitka (`native/nuitka_constants.py`, onefile payload); the `.py` source path (`compile()` + the
same walker); routing (`dispatch/router.py`: `MANAGED_PYTHON`, the PyInstaller cookie before the
native pass, onedir `base_library.zip`); wiring in `pipeline.py` / `ingest/extract.py`; rules
(`params/python_rules*.toml`, `RULE_FILES["python"]`); schema (`ParamSpec.keyword`, the `store`
fact kind, `memory_cost` / `parallelism`); provider-internal skipping (`cryptography.*`,
`Crypto.*` ... calling into themselves); PyInstaller 5.x encrypted-PYZ decryption (a 5.x sample
first); README.

Facts-format note for the rules phase: `params/apply.py` reads `args` by position only; the
Python facts add `kwargs` (name -> values), so `ParamSpec.keyword` must look there first and
fall back to the position. Dotted constants arrive as `{"name": "Crypto.Cipher.AES.MODE_GCM"}`
(a new value kind, for the `py_symbol` decoder), byte-string lengths as `{"len"}` as for the
JVM, objects made by calls as `{"site"}` + `{"call": "<callee>"}`; a method on such an object is
`<maker>.<method>` with the maker's site in `receiver`, so `bytecode_report.link_algorithms`
works unchanged.
