# 0024 — Python: scripts, bytecode, PyInstaller bundles, Nuitka binaries

**Written:** 2026-11-09. **Status:** plan approved 2026-11-09 (decisions in section 8); measurements 5.1-5.3 done 2026-11-09 (section 9); 5.4 real artifacts and the bench re-score open. **For:** a new
artifact class: which algorithms, key sizes, curves, modes, paddings, hashes, KDF costs, TLS
versions / suites and libraries a Python artifact uses -- `.py` scripts, `.pyc` bytecode (every
CPython 3.x magic), PyInstaller bundles (CArchive + PYZ inside ELF / PE / Mach-O) and
Nuitka-compiled binaries (onefile, standalone). Inventory facts only. Same `call_sites` /
`parameter_summary` output as Go (0019), C (0020-0022) and JVM / .NET (0023).

## Why

Python is the one artifact class the scanner cannot read at all. The bench already holds 75
Python inputs (`crypto-bench/generators/python/gen_python.py`: 32 scripts, 32 `.pyc`, 8 PyInstaller
onefile, 3 Nuitka onefile, all CPython 3.12 in WSL, plus a hello-world `.py` / `.pyc` negative).
Last full run with them (`results/run_20261019_114536_all-but-capa`, `cbom-scan`):

| form | inputs | expected algorithms found | false positives |
|---|--:|--:|--:|
| script `.py` | 32 | **0 / 64** | 0 |
| `.pyc` | 32 | **0 / 64** | 0 |
| PyInstaller | 8 | **0 / 9** | 3 (`DH` from the bootloader / libpython bytes) |
| Nuitka | 3 | **0 / 4** | **31** |

`.py` and `.pyc` fall to `UNRECOGNIZED_FORMAT` in `dispatch/router.py` (no magic it knows);
PyInstaller and Nuitka executables are routed native, so only the bootloader and the
interpreter's own code are seen -- the application's bytecode is zlib / zstd-compressed inside,
and for Nuitka the false positives are the statically linked CPython's own hash
implementations, reported as if the program used them.

Python artifacts are common in the inventory's target estates: internal tools shipped as
PyInstaller `.exe`, AWS CLI v2 (a PyInstaller build), yt-dlp, mitmproxy, borgbackup release
binaries, and plain `.py` / `.pyc` in containers and wheels. Their crypto API is high level and
self-describing (`rsa.generate_private_key(public_exponent=65537, key_size=2048)`,
`AES.new(key, AES.MODE_GCM)`, `hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)`), and in
bytecode the call names and constants are kept verbatim, so most parameters are readable
**without Ghidra**, as for the JVM.

## 1. Knowledge bases surveyed (checked 2026-11-09, from the sources themselves)

| Source (pinned) | Python content | Licence (read from its LICENSE) | Use here |
|---|---|---|---|
| **QuantShield KB** (user's, commit `cd86e31`, `knowledge_base/Python/`) | `crypto_api_spec/<lib>_crypto_api_spec.csv` for 22 libraries, **319 decision points** (table below), `python_constants.csv` (511 dotted constants -> algorithm: `AES.MODE_GCM`, `ssl.TLSVersion.TLSv1_2`, `ec`-style curves, JOSE `alg` names, Tink templates), `PYSRC2CPG-FACTS.md` (Joern-specific, not used). Rows carry a `raw_sources/<version>/...:line` signature citation (cryptography 50.0.2, pycryptodome 3.24.0, stdlib via typeshed 2026-10-08, ...). `common/kdf_cost_arguments.csv` / `salt_arguments.csv`: **0 Python rows** | internal; each row inherits its library's licence (next table) | decision points = the **coverage denominator** and the unclassified-call list (as 0020 / 0023); dotted names match what bytecode import resolution yields (`Crypto.Cipher.AES.new`, `cryptography.hazmat.primitives.ciphers.algorithms.AES`) |
| **cbomkit / sonar-cryptography** `python/` at `bee9964` (2026-10-23, the commit 0023 vendored for Java) | 16 rule classes, **59 detection rules, 87 `withMethodParameter` readers**, all **pyca/cryptography** (`aead`, `asymmetric` DSA / DH / EC / RSA / sign, `fernet`, `hash`, `kdf` (PBKDF2, scrypt, HKDF, KBKDF, ConcatKDF, X963), `keyagreement`, `mac` (HMAC, CMAC, Poly1305), `padding`, `symmetric`, `wrapping`). No hashlib, ssl, PyCryptodome, PyNaCl | **Apache-2.0** (`LICENSE.txt`) | generated rules `python_rules_pqca.toml`, as 0019 / 0023 |
| **CodeQL** `python/ql/lib/experimental/cryptography/` (last change `dbd3125`, 2025-09-01) + `semmle/python/frameworks/{Cryptography,Cryptodome,Rsa,Paramiko}.qll` | `CryptographyModule.qll` (1,028 lines, pyca), `stdlib/HashlibModule.qll`, `HmacModule.qll`, `CryptoAlgorithmNames.qll`; framework models feed `py/weak-crypto-key`. **No `experimental/quantum` for Python** (404 at `main`) | **MIT** (`LICENSE`) | cross-check only (as `JCA.qll` in 0023) |
| **typeshed** stdlib stubs (the KB's `stdlib` rows cite `_hashlib.pyi`, `ssl.pyi`) | signatures of `hashlib`, `hmac`, `ssl`, `secrets` | Apache-2.0 (+ MIT for parts; `LICENSE`) | signature check for stdlib rules (arity, keyword names), as Go rules are checked against Go's API listing |
| **CPython** (`Include/internal/pycore_magic_number.h`, `Lib/opcode.py`, `Lib/_opcode_metadata.py`, `Lib/importlib/_bootstrap_external.py` per tag) | the pyc magic history and every version's opcode table, cache sizes, `HAVE_ARGUMENT` | **PSF-2.0** (+ 0BSD for doc examples; `LICENSE` at `main`) | the number source for the bytecode reader, through a generator (section 3) |

Licences of the libraries whose rows the KB holds (each `LICENSE` read 2026-11-09 from the
upstream repository; where the KB vendored one in `raw_sources`, that copy agrees):

| library | KB decision points | licence | |
|---|--:|---|---|
| cryptography (pyca) | 94 | Apache-2.0 **or** BSD-3-Clause (`LICENSE` + `LICENSE.APACHE` / `.BSD`) | use |
| pycryptodome / pycryptodomex | 72 | BSD-2-Clause, parts public domain (`LICENSE.rst`) | use |
| stdlib (`hashlib`, `hmac`, `ssl`) | 22 | PSF-2.0; rows cite typeshed (Apache-2.0) | use |
| passlib | 19 | BSD (`LICENSE`, foss.heptapod.net) | use |
| pysodium | 15 | BSD-2-Clause (`LICENSE.txt`) | use |
| pynacl | 11 | Apache-2.0 | use |
| ecdsa (python-ecdsa) | 9 | MIT-style (`LICENSE`) | use |
| josepy | 9 | Apache-2.0 | use |
| m2crypto | 8 | BSD-2-Clause per PyPI metadata (0.51.0); **`LICENCE` file not reached** (gitlab 404) -- read before vendoring | use if confirmed |
| pyopenssl | 7 | Apache-2.0 | use |
| authlib | 6 | BSD-3-Clause | use |
| python-jose | 6 | MIT | use |
| rsa (python-rsa) | 4 | Apache-2.0 | use |
| pyjwt | 4 | MIT | use |
| argon2-cffi | 3 | MIT | use |
| liboqs-python (`oqs`) | 3 | MIT (`LICENSE.txt`) | use |
| bcrypt | 2 | Apache-2.0 | use |
| tink-py | 2 | Apache-2.0 | use |
| pgpy | 2 | BSD-3-Clause | use |
| python-gnupg | 2 | BSD-3-Clause | use |
| **paramiko** | **11** | **LGPL-2.1** | **excluded** (brief: nothing derived from GPL / LGPL) |
| **jwcrypto** | **8** | **LGPL-3.0** | **excluded** |

So **300 decision points** are usable; the 19 from paramiko and jwcrypto are not vendored or
read by any generator (question 1). Gaps the KB itself has, visible already: no `secrets`,
no `ssl.SSLContext.minimum_version` / `maximum_version` / `options` (attribute stores, not
calls -- section 3.5), no `set_ecdh_curve`, `hashlib.file_digest`; PyCryptodome rows name only
`Crypto.*` (the 37 `Cryptodome.*` mentions are constants), so `pycryptodomex` needs the same
rules under the second top-level package.

## 2. Prior art

### Tools that read the artifacts

| Tool | What | Version coverage | Licence (`LICENSE` / `COPYING`) | Use |
|---|---|---|---|---|
| **pyinstxtractor** (extremecoders-re) | extracts CArchive + PYZ, rewrites pyc headers | PyInstaller 2.0-6.x | **GPL-3.0** | **rejected** (format knowledge only, section 3.2) |
| **pyinstxtractor-ng** | same, standalone (no host-Python match), decrypts 4.x-5.x PYZ | same | **GPL-3.0** | **rejected** |
| **xdis** (rocky) | cross-version marshal + disassembler, the base of the decompilers | 1.0-3.13 | **GPL-2.0** (`COPYING`) | **rejected** -- the obvious library to vendor, and not allowed |
| **uncompyle6** / **decompyle3** (rocky) | decompilers | 1.0-3.8 / 3.7-3.8 | **GPL-3.0** | rejected; not needed (we read calls, not source) |
| **pycdc** (Decompyle++) | C++ disassembler / decompiler | 1.0-3.13 partial | **GPL-3.0** | rejected |
| **PyLingual** (Wiedemeier et al., IEEE S&P 2025; github syssec-utd/pylingual) | NLP-based decompiler with instruction-level "perfect decompilation" check | 3.6-3.12 in the paper; README: "all released Python versions since 3.6" | **GPL-3.0** | rejected; its finding matters (below) |
| **nuitka-extractor** (extremecoders-re) | unpacks the Nuitka **onefile** payload (DLLs, `.so`, data; "a nuitka compiled executable doesn't contain pyc file") | onefile, PE + ELF; signed PE not supported | **MIT** (`LICENSE`) | format cross-check for the onefile reader |
| **binary refinery** `xtnuitka` | the same payload, PE overlay or resources, `KA` magic | onefile | not checked (page states none) | not used |
| **Nuitka** itself | compiler; `constants_blob_spec.h` documents the constants-blob tags | -- | **AGPL-3.0** + "Nuitka Runtime Library Exception 1.0" (`LICENSE.txt`, README, `develop` 2026-11-08) | not vendored (question 2) |
| **PyInstaller** itself | `PyInstaller/archive/readers.py`, `loader/pyimod01_archive.py` define CArchive / PYZ | -- | **GPL-2.0-or-later WITH Bootloader-exception**; rthooks / fake-modules Apache-2.0; `isolated/` also MIT (`COPYING.txt`) | read for the layout only; nothing copied (question 2) |

Every maintained bytecode reader is GPL. The scanner therefore needs its **own** marshal reader
and per-version opcode tables, generated from CPython (PSF-2.0). That is less work than it
sounds: we need instructions, constants, names and call shapes, not control-flow recovery or
decompilation -- the part that makes decompilers hard.

### Measured numbers in the literature

| Work | Numbers | Relation |
|---|---|---|
| Chen, Xie, Li, *Beyond Source: An Empirical Study of Python Bytecode Security Risks*, arXiv 2608.12853 (2026-08) | 1,034,843 PyPI artifacts; 7,388 contain bytecode; 228,578 `.pyc`, 28,193 source-less; CPython 3.8-3.14; at least one decompiler emitted source for 204,901 of 204,904 in-scope files ("emission rather than verified functional equivalence"); fuzzing the tools: 1,009 deduplicated crashes, 261 potential memory-corruption groups | real `.pyc` in the wild span **3.8-3.14**, and the existing tools are **not robust against hostile bytecode** -- a reason (besides licence) to own a bounds-checked reader that never executes `marshal.loads` on input |
| Wiedemeier et al., *PyLingual*, IEEE S&P 2025 | perfect decompilation "by an average of 45%" over the best existing decompiler across four datasets (benign + malicious); 3.6-3.12 | decompilation is unreliable across versions; we do not decompile |
| Wickert, Baumgärtner, Breitfelder, Mezini, *Python Crypto Misuses in the Wild* (LICMA), ESEM 2021, arXiv 2109.01109 | 895 GitHub Python apps + 51 MicroPython projects; 52.26% of projects with crypto use have >= 1 misuse, 1,501 misuses; **only about 7% are in the application's own code**, the rest in its dependencies; libraries covered: PyCrypto, PyCryptodome, cryptography, M2Crypto, PyNaCl, hashlib | source, misuse; but the 7% is the number that shapes the design: in a PyInstaller bundle almost every crypto call site belongs to bundled packages, so call sites must carry their module (section 4) |
| Koutsokostas, Patsakis, *Python and Malware*, SECRYPT 2021 (arXiv 2105.00565) | PyInstaller-built samples evaded multi-engine scanners; Nuitka binaries the same (no detection rates in the abstract) | packers defeat byte-pattern tools; our reader opens the package instead |
| This repo, 0017 (.NET single-file bundles), 0023 (JVM / .NET call sites) | 0023: 98 JVM + Android sites, padding 22/22, hash 11/11, 0 wrong | the bundle-extraction and bytecode-facts patterns reused here |

No prior work maps Python bytecode or packaged Python executables to CBOM parameters with a
measured accuracy.

## 3. What each artifact contains (verified against the sources named)

### 3.1 `.pyc`: header and magic (CPython `pycore_magic_number.h`, `main`, 2026-11-09)

A pyc starts with a 2-byte little-endian magic number followed by `\r\n`; the magic changes with
every bytecode-incompatible change, **including pre-releases**, so the table must map every listed
number, not one per release. Final-release magic (the last number a version line got), with how
many numbers the line used:

| CPython | magic (final) | bytes on disk | numbers in the line | header |
|---|--:|---|--:|---|
| 3.0 | 3131 | `3b 0c 0d 0a` | 2 | 8 B: magic, mtime |
| 3.1 | 3151 | `4f 0c 0d 0a` | 2 | 8 B |
| 3.2 | 3180 | `6c 0c 0d 0a` | 3 | 8 B |
| 3.3 | 3230 | `9e 0c 0d 0a` | 5 | 12 B: + source size |
| 3.4 | 3310 | `ee 0c 0d 0a` | 7 | 12 B |
| 3.5 | 3350 (3.5.0-3.5.2) / 3351 (3.5.3+) | `17 0d 0d 0a` | 5 | 12 B |
| 3.6 | 3379 | `33 0d 0d 0a` | 11 | 12 B |
| 3.7 | 3394 | `42 0d 0d 0a` | 5 | 16 B (PEP 552): magic, flags, then mtime + size or 8-byte SipHash |
| 3.8 | 3413 | `55 0d 0d 0a` | 6 | 16 B |
| 3.9 | 3425 | `61 0d 0d 0a` | 6 | 16 B |
| 3.10 | 3439 | `6f 0d 0d 0a` | 10 | 16 B |
| 3.11 | 3495 | `a7 0d 0d 0a` | 46 | 16 B |
| 3.12 | 3531 | `cb 0d 0d 0a` | 32 | 16 B |
| 3.13 | 3571 | `f3 0d 0d 0a` | 22 | 16 B |
| 3.14 | 3627 | `2b 0e 0d 0a` | 28 | 16 B |
| 3.15 / 3.16 (pre-release) | 3650-3666 / 3700-3706 | | 17 / 7 | 16 B |

Flags (3.7+): bit 0 = hash-based, bit 1 = check_source (the bench's pycs are `UNCHECKED_HASH`).
The body is one `marshal`led code object. The generator reads the magic comment block (214
3.x entries) into `version -> magics`; detection = `head[2:4] == b"\r\n"` and the number in the
table, which also routes on content, not extension, as `router.py` requires.

**Why we cannot use `dis` / `marshal` of the scanner's own interpreter.** `marshal.loads` only
loads code objects of its own version (and crashes on hostile input, per 2608.12853), and `dis`
decodes only its own opcode table. Across 3.x, the things that change are known and finite:

- instruction encoding: 3.0-3.5 variable length (opcode, plus a 2-byte argument when
  `opcode >= HAVE_ARGUMENT`); 3.6+ 2-byte wordcode with `EXTENDED_ARG`; 3.11+ inline `CACHE`
  entries after some opcodes (`_inline_cache_entries` / `_cache_format` in `opcode.py`);
- opcode numbers: renumbered in most releases (3.13 largely re-sorted); from 3.13 the table lives
  in `Lib/_opcode_metadata.py`;
- call shapes: `CALL_FUNCTION` / `CALL_FUNCTION_KW` (names in a const tuple) / `CALL_FUNCTION_EX`
  (<= 3.10), `LOAD_METHOD` + `CALL_METHOD` (3.7-3.10), `PRECALL` + `CALL` + `KW_NAMES` (3.11),
  `CALL` + `KW_NAMES` (3.12), `CALL` / `CALL_KW` (3.13+); `LOAD_GLOBAL` / `LOAD_ATTR` carry a
  low "push NULL / method" bit from 3.11 / 3.12; 3.14 adds `LOAD_SMALL_INT` (ints 0-255 are no
  longer in `co_consts`);
- code-object marshal layout: `co_posonlyargcount` from 3.8; `co_qualname`,
  `co_exceptiontable`, `co_localsplusnames` / `kinds` replacing varnames / cellvars / freevars
  from 3.11; marshal `FLAG_REF` back-references from 3.4 (version 3+); slices from 3.14
  (version 5).

All of it is data in CPython's own files, so a generator over vendored tags
(`v3.0 .. v3.14.x`, plus the current 3.15 pre-release) produces the tables, and CPython's own
`dis` becomes the **independent cross-check** (section 5.2), as dnfile was for 0017.

### 3.2 PyInstaller (layout read from `readers.py` / `pyimod01_archive.py`, `develop`)

- **CArchive (PKG)** appended to the bootloader. Cookie, network byte order `!8sIIII64s`
  (88 bytes): magic **`MEI\014\013\012\013\016`**, package length, TOC offset, TOC length,
  Python version (`312` for 3.12), Python library name (`libpython3.12.so.1.0`,
  `python312.dll`). PyInstaller 2.0 had a 24-byte cookie without the name. The reader finds the
  cookie by searching back from the end, which also covers ELF builds that carry the package in a
  `pydata` section and Mach-O builds that embed it in a segment (to confirm on built samples).
- **TOC entries** `!IIIIBc` + name: entry length, offset, compressed length, length, compression
  flag (zlib), type code: `b` binary, `d` dependency, `z` / `Z` PYZ, `m` module, `M` package,
  `s` script (the entry points), `x` data, `o` runtime option, `l` splash.
- **PYZ**: `PYZ\0`, the 4-byte pyc magic of the build's Python, `!i` TOC offset, a marshalled TOC
  (`name -> (typecode, offset, length)`; module 0, package 1, data 2 (deprecated), namespace
  package 3); each entry zlib-compressed marshalled code **without a pyc header**. Scripts (`s`)
  are marshalled code too. So PYZ needs the marshal reader even to list itself.
- **Encryption**: `--key` (AES via tinyaes, PyInstaller 4.x-5.x) encrypted PYZ entries; removed
  in 6.0 (`pyz_crypto.py` now raises `RemovedCipherFeatureError`). The key ships inside the same
  archive (`pyimod00_crypto_key`), which is how extractors decrypt -- to be confirmed on a 5.x
  build before relying on it.
- **onedir** mode (the default): the executable still carries a PKG with the scripts and the
  PYZ; binaries sit beside it in `_internal/`, and `base_library.zip` holds stdlib pycs. A zip
  is routed to the JVM path today; a zip whose members are pycs must go to the Python path.
- What a bundle gives beyond code: `b` entries are the native parts (`libcrypto-*.so`,
  `_ssl`, `_hashlib`, `cryptography/hazmat/bindings/_rust.abi3.so` with OpenSSL statically
  linked, PyCryptodome's `_raw_aes.abi3.so` ...) for the native path; `x` entries can be
  certificates and configs for the existing config / cert scanners; package `__version__`
  constants and any bundled `*.dist-info/METADATA` give **library versions** for the CBOM's
  library components (as Go buildinfo does).

### 3.3 Nuitka (Nuitka's published API docs; nuitka-extractor's `main.go`)

Nuitka translates each module to C and links it against libpython. **No bytecode survives** for
compiled modules; calls become C calls into CPython (`LOOKUP_ATTRIBUTE(tstate, obj,
mod_consts[12])`, `CALL_FUNCTION_WITH_ARGS2(...)`), and every Python-level constant -- module
names, attribute names (`"sha256"`, `"MODE_GCM"`, `"new"`), strings, ints, bytes -- is
serialised into one **constants blob**:

- located per platform (`HelpersConstantsBlob.c`): Windows `_NUITKA_CONSTANTS_FROM_COFF_OBJ`
  (a resource in current releases), macOS a Mach-O section, Linux `_NUITKA_CONSTANTS_FROM_CODE`
  (a C array, `constant_bin_data`, in read-only data -- the symbol may be stripped, the bytes are
  not);
- structure: a sequence of **per-module sections**, each a NUL-terminated module name, a `uint32`
  size, then a `uint16` count and that many tagged values; a section named `.bytecode` holds
  modules Nuitka kept as bytecode (those go through the pyc path);
- tags: one byte each (`constants_blob_spec.h`: `'a'` attribute name, `'u'` / `'v'` UTF-8 text,
  `'b'` / `'c'` bytes, `'l'` / `'q'` / `'g'` / `'G'` ints, `'T'` tuple, `'C'` code object, `'.'`
  end, 39 in all; "kept in simple numeric form, so Python code can parse this file").
- **onefile**: the real executable plus libpython and extension modules are packed as a payload:
  ELF -- the file's last 8 bytes are the payload size (little-endian) and the payload starts
  with `KA` + `X` (stored) or `Y` (zstd); PE -- the payload is `RT_RCDATA` resource **27**. Entries:
  file name (UTF-16LE in nuitka-extractor's reader), `uint64` size, newer releases a 4-byte CRC32
  or archive size, data. `zstandard` is already an optional dependency (`archives` extra).
- **standalone**: an `app.dist/` directory -- main binary, libpython, `*.so` / `*.pyd` per
  extension module; nothing packed.
- Nuitka Commercial's constants-protection plugin encrypts the blob: unreadable, flagged.

So for Nuitka, per module we get **which crypto modules and attributes it references and which
literals it holds**, not which literal went to which call. That is identification plus candidate
parameters, honestly labelled; exact call-site values would need Ghidra to resolve
`mod_consts[N]` loads to the blob's N-th value (question 7).

### 3.4 The interpreter is not the application

Every bundle contains a CPython whose `_hashlib`, `_ssl`, `_md5` / `_sha1` / `_sha2` / `_sha3` /
`_blake2` (HACL* from 3.12) and libcrypto implement MD5, SHA-1, SHA-2, SHA-3, BLAKE2, AES,
RSA, ECDSA, DH, TLS. The bench lists these as `also_present`; the scanner reports them as findings
of the executable (the 31 Nuitka false positives). Findings from the interpreter and from native
libraries inside a Python bundle must be marked **runtime-provided (present, not attributed)**,
and the application's algorithms come from its bytecode / constants.

### 3.5 Shapes a Python crypto call takes (what the facts must express)

- dotted names through imports: `import hashlib as h; h.sha256()`, `from Crypto.Cipher import
  AES; AES.new(...)`, `import Crypto.Cipher.AES as A` -- resolved from `IMPORT_NAME` /
  `IMPORT_FROM` / `STORE_*` to the KB's fully qualified names;
- **keyword arguments** (`key_size=2048`, `curve="P-256"`, `count=100_000`, `n=2**14`): the
  common case, and the rules schema has only positions (`ParamSpec.arg`);
- symbolic constants passed by name: `AES.MODE_GCM`, `ssl.PROTOCOL_TLS_CLIENT`,
  `ec.SECP384R1()`, `hashes.SHA256()`, `padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), ...)`
  -- nested object construction, as JVM specs;
- **attribute stores**, not calls: `ctx.minimum_version = ssl.TLSVersion.TLSv1_2`,
  `ctx.options |= ssl.OP_NO_TLSv1`;
- lengths: `os.urandom(32)`, `secrets.token_bytes(32)`, `get_random_bytes(16)`, `b"..."` literals
  as key / nonce / salt sizes (the JVM's `new byte[n]`);
- module-level constants (`KEY_SIZE = 2048` then `generate(KEY_SIZE)`): `LOAD_GLOBAL` of a name
  stored once with a constant in the module code object.

## 4. Design (additive to 0023's bytecode path)

- **Vendored** (`scripts/vendor_fetch.py`, pinned, licence beside each):
  `cpython-bytecode-tables` -- per tag `Lib/opcode.py`, `Lib/_opcode_metadata.py` (3.13+),
  `pycore_magic_number.h` (current) and `Lib/importlib/_bootstrap_external.py` (older magic
  history), PSF-2.0; `sonar-cryptography-python-rules` (Apache-2.0, `bee9964`, the 16 rule
  sources as one derived file, like the Java ones); `qs-knowledge-base-python` (KB commit
  `cd86e31`, the 20 permitted libraries' spec CSVs + `python_constants.csv`; paramiko / jwcrypto
  rows and `raw_sources` left out); typeshed `hashlib`, `_hashlib`, `hmac`, `ssl`, `secrets` stubs
  (Apache-2.0); `codeql-python-crypto-model` (MIT, cross-check only).
- **Generators** (`--check`, tests assert current):
  `scripts/generate_python_bytecode_tables.py` -> `managed/py_tables_generated.py` (magic ->
  version, per-version opcode name / number / arg kind / cache size); 
  `scripts/generate_python_param_rules.py` -> `params/python_rules_pqca.toml` (sonar) +
  `params/python_rules_kb.toml` (what each KB call is, `Crypto.*` duplicated to `Cryptodome.*`)
  + `params/python_api_generated.py` (300 decision points); every rule's arity and keyword names
  checked against the library signature the KB cites (typeshed for stdlib).
  Hand-written `params/python_rules.toml` (`extends` / `replaces`): ssl attribute stores,
  `set_ciphers` (OpenSSL cipher strings -> suites via the existing OpenSSL name table),
  `set_ecdh_curve`, `secrets`, `os.urandom` lengths, oqs mechanism names, JOSE `alg` strings,
  argon2 / scrypt / bcrypt costs. `params/python_api.py`: decision points with no parameter, by
  reason. `RULE_FILES["python"]`.
- **As built (2026-11-09):** the reader lives in its own package,
  `src/cbom_binary_scanner/_internal/python/`, not under `managed/`: `pyc.py`,
  `marshal_reader.py` (was `py_marshal.py`), `disasm.py` (was `py_disasm.py`), `facts.py` (was
  `py_facts.py`; the stack simulation `py_flow.py` is folded into it), `tables_generated.py`
  (was `managed/py_tables_generated.py`), `pyinstaller.py` (was `ingest/pyinstaller.py`),
  `source.py`, `nuitka.py`, `resolver.py`; the generator is `scripts/generate_python_tables.py`
  (was `generate_python_bytecode_tables.py`). Integration notes: `0024-integration-notes.md`.
- **New modules** (managed side, no Ghidra; names as planned, see "As built"):
  - `managed/pyc.py` -- header, magic -> version, flags; `managed/py_marshal.py` -- a
    bounds-checked marshal reader producing a version-neutral `CodeObject` (consts, names,
    qualname, first line, bytecode); never calls `marshal.loads` on input; depth, size and ref
    limits.
  - `managed/py_disasm.py` -- instructions per version from the generated tables (caches skipped,
    `EXTENDED_ARG` folded).
  - `managed/py_flow.py` -- the stack simulation (`flow.py`'s counterpart): constants, import
    aliases -> dotted names, attribute chains, the creating site of an object, keyword names per
    call shape, module-global constants; forward branches merged as in the JVM flow.
  - `managed/py_facts.py` -- one fact per watched call or attribute store, the shape
    `params/apply.py` reads: `{"caller": "app.crypto:make_key", "callee":
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key", "address": "34",
    "line": 12, "args": [...], "kwargs": {"key_size": [{"int": 2048}]}, "site": [34]}`.
  - `managed/py_source.py` -- `.py` scripts: `compile()` with the scanner's interpreter (parses,
    never executes; size and nesting limits), then the same walker on the resulting code object.
    One walker for source and bytecode. Source the host cannot parse (Python 2, newer syntax)
    -> coverage flag.
  - `managed/py_resolver.py` -- identification evidence (algorithm, `called`, `module:line`) from
    the same facts, so components exist on every scan, as the JVM / .NET resolvers do.
- **Containers** (`ingest/`): `ingest/pyinstaller.py` (CArchive, PYZ, onedir `base_library.zip`)
  and `ingest/nuitka.py` (onefile payload, standalone directory recognised by its main binary +
  libpython), wired like `_extract_dotnet_bundle` in `extract.py`: PYZ / script entries become
  synthetic pycs (the PYZ's magic prepended), `b` entries go to the native path, `x` entries to
  normal containment. Encrypted PYZ: decrypt if the key is in the archive, else flag.
- **Nuitka constants**: `native/nuitka_constants.py` locates the blob (resource / section /
  read-only data validated by walking module sections to a clean end), decodes the tags, and
  emits per-module evidence: crypto modules and attributes referenced (`Crypto.Cipher` + `AES` +
  `new` + `MODE_GCM` -> AES, mode GCM *candidate*) and literals as candidate values, scored as
  `candidates`, never `exact`. Version from the libpython it links.
- **Routing** (`dispatch/router.py`): `AnalyzerTarget.MANAGED_PYTHON` for pyc magic; a PyInstaller
  cookie or Nuitka marker in an ELF / PE / Mach-O adds the bundle reader before the native pass
  (the `.NET` bundle precedent); `.py` by content (question 4).
- **Schema / engine, additive only**: `ParamSpec.keyword` (a parameter read by keyword or by
  position, whichever the call used); a `store` fact kind for attribute assignment
  (`symbols = ["ssl.SSLContext.minimum_version="]`); decoders `py_symbol` (dotted constant ->
  name via the KB's 511 constants: `AES.MODE_GCM` -> GCM, `ssl.TLSVersion.TLSv1_2` -> TLS 1.2),
  `py_hash_object` (`hashes.SHA256()`, `SHA256` module, `"sha256"` string, `hashlib.sha256`),
  `py_curve`, `openssl_cipher_string`, `jose_alg`, `oqs_mechanism`, `py_len` (bytes literal /
  `urandom(n)`). Possibly fields `memory_cost`, `parallelism` for scrypt `r, p` / Argon2
  (question 8). `params/bytecode_report.py` unchanged in shape: `language = "python"`.
- **Library code vs application code** (LICMA's 7%): calls made *inside* a crypto library's own
  modules (`cryptography.*`, `Crypto.*`, `Cryptodome.*`, `nacl.*`, `OpenSSL.*`, `jwt.*`, `jose.*`,
  `passlib.*`, `hashlib`, `ssl`, ...) are implementation, skipped as `_is_provider_internal` does
  for the JVM. Calls in other bundled packages (`urllib3`, `requests`, `botocore`) are real usage
  and are reported with their module, so the CBOM can tell the app's `__main__` from its
  dependencies (question 5).
- **Not new:** no new rules engine, no Ghidra dependency, no new CBOM path -- reports join
  `ScanResult.parameters` and `cbom/parameters.py` emits `call_sites`, `parameter_summary`,
  `describes`, promoted fields as for the JVM.

## 5. Measurement plan

1. **API coverage** (`scripts/param_api_coverage.py --library python`, test-asserted): the
   300 permitted KB decision points + sonar's 59 rules vs our rules, per library; explained
   (`NO_PARAMETER`: the class is the algorithm, `hashlib.sha256`, `nacl.secret.SecretBox`) vs
   missing; APIs beyond the KB (ssl stores, `secrets`, `set_ecdh_curve`) counted separately.
   Target as in 0023: **0 missing**.
2. **Bytecode reader cross-check** (independent oracle): for each CPython 3.8-3.14 in WSL,
   `compileall` its own `Lib/` and run its own `dis` over every code object; our disassembler must
   agree instruction for instruction (opcode, argument, resolved const / name). Older lines
   (3.0-3.7) against pycs from python-build-standalone / Debian archive interpreters where
   available, else the CPython test suite's sample pycs. Number reported: code objects and
   instructions agreeing / total, per version.
3. **Accuracy on ground truth** (`crypto-bench/studies/pyparams/`, the `goparams` shape, programs
   with `truth.toml`): p01 hashlib / hmac (`hashlib.new("sha256")`, `file_digest`); p02 KDFs
   (`pbkdf2_hmac`, `scrypt`, pyca PBKDF2HMAC / Scrypt / HKDF, argon2-cffi, `bcrypt.gensalt(rounds=)`,
   passlib); p03 pyca symmetric (`Cipher(algorithms.AES(k), modes.GCM(iv))`, AESGCM,
   ChaCha20Poly1305, Fernet); p04 pyca asymmetric (RSA by keyword, EC curves, Ed25519 / X25519,
   PSS / OAEP + hashes, DH); p05 PyCryptodome and pycryptodomex (`AES.new(k, AES.MODE_GCM)`,
   `RSA.generate(3072)`, `ECC.generate(curve=)`, `PBKDF2(count=, hmac_hash_module=)`, DSS,
   PKCS1_OAEP); p06 ssl (protocols, version stores, `options`, `set_ciphers`, `set_ecdh_curve`);
   p07 pyOpenSSL, PyNaCl, `secrets`; p08 JOSE (PyJWT, python-jose, authlib `alg`); p09 oqs
   (`KeyEncapsulation("ML-KEM-768")`, `Signature("ML-DSA-65")`); p10 run-time values (must give no
   value); p11 values through module globals and a helper's parameter; p12 aliasing and dynamic
   dispatch (`getattr(hashlib, name)` -> unclassified, never guessed). Built per program for
   **CPython 3.8, 3.9, 3.10, 3.11, 3.12, 3.13, 3.14** as `.py`, `.pyc` (timestamp and
   unchecked-hash), PyInstaller onefile + onedir (ELF); Nuitka onefile + standalone for 3.10,
   3.12, 3.13 (slow builds); a Windows PE subset (PyInstaller 3.12 / 3.13, Nuitka 3.12) built on
   the Windows host. About 12 x 7 x 4 + 12 x 3 x 2 + ~36 = **~444 artifacts**. Verdicts exact /
   candidates / wrong / missed per field and per form; **wrong = 0** is the gate; Nuitka scored
   as candidates by design. The bench's 75 Python inputs are re-scored before / after (baseline
   in "Why").
4. **Real artifacts** (no truth; ranked unclassified calls and unread arguments, top items fixed
   and re-run, as 0020-0023): release binaries of open-source PyInstaller apps, each checked to
   be PyInstaller when fetched -- yt-dlp (Linux / Windows / macOS; pycryptodomex), AWS CLI v2
   (Linux installer), mitmproxy (cryptography + pyOpenSSL), borgbackup (`borg-linux64`),
   Electrum (Windows), plus `.pyc`-only wheels from PyPI (2608.12853 counts 28,193 source-less
   pycs) and two or three Nuitka-built open-source releases if any are found (none confirmed yet).

**What WSL Ubuntu would need (not installed by this dossier):** `uv` (MIT / Apache-2.0) and
`uv python install 3.8 3.9 3.10 3.11 3.12 3.13 3.14` (python-build-standalone), or the deadsnakes
PPA; one venv per version with the newest release of each library that version supports, pinned
in the build script (cryptography, pycryptodome, pycryptodomex, PyNaCl, pyOpenSSL, bcrypt,
argon2-cffi, PyJWT, python-jose, authlib, passlib, ecdsa, rsa, tink where wheels exist,
liboqs-python + a liboqs shared library built from source with cmake); PyInstaller 6.x (a
release supporting each interpreter; the bench pins 6.11.1 under 3.12), PyInstaller 5.13 once
for an encrypted-PYZ sample; Nuitka 2.x with `zstandard`, `ordered-set`, `patchelf` (apt),
optionally `ccache`. Existing: `/root/bpy` (3.12, cryptography 43.0.3, pycryptodome 3.21.0,
PyInstaller 6.11.1, Nuitka 2.5.1), gcc. Windows host: python.org 3.12 / 3.13 installers,
PyInstaller, Nuitka (downloads its MinGW). Mach-O: no macOS machine -- unit tests on fetched
real macOS builds only (question 6).

Not counted as done until all four numbers are in this dossier with before / after, and ruff,
mypy, pytest are green with the JVM / .NET / Go / C tests unchanged.

## 6. Expected gaps (to be confirmed by the numbers)

- **Nuitka**: constants per module, not per call -- candidates, not exact values, until a Ghidra
  `mod_consts` pass exists; Nuitka Commercial's constants protection: unreadable, flagged.
- **Obfuscators**: PyArmor (encrypted code objects, decrypted at run time), custom-marshal
  bundles, PyInstaller 4.x-5.x PYZ whose key is not in the archive: flagged, not read.
- **Other freezers** not in this scope: py2exe, cx_Freeze, PyOxidizer, Briefcase, shiv / zipapp
  (`.pyz` zips with `__main__.py`: small follow-up -- the zip already opens). **Cython**
  extension modules are native code; the native path sees them, and their `__pyx_k_*` /
  `__pyx_n_s_*` string tables are a possible later pass.
- **Python 2.x** pycs (magic 62211 for 2.7, `\r\n` too) and old PyInstaller 2.7 bundles: not in
  scope unless asked (question 3).
- Values that cross function or module boundaries beyond a module global or one helper
  parameter; dynamic dispatch (`getattr`, `importlib.import_module(name)`), `**kwargs` built at
  run time: unclassified / unread, never guessed.
- Method calls on objects made in another function (`key.sign(data, padding.PSS(...),
  hashes.SHA256())`): the receiver's algorithm is unknown, but the arguments are fully qualified,
  so padding and hash are still read; the algorithm comes from where the key was made, if seen.
- paramiko and jwcrypto: no rules derived from their LGPL sources (question 1).
- Mach-O bundles: format-tested only on fetched builds.

## 7. Questions for the user

1. **paramiko (LGPL-2.1) and jwcrypto (LGPL-3.0).** Their KB rows are excluded per the brief.
   Write a handful of rules by hand from their public documentation (API names and keyword
   names only), or leave both uncovered? paramiko is common (Fabric, Ansible, many internal
   tools).
2. **Formats documented only in GPL-family code.** PyInstaller's CArchive / PYZ layout (GPL-2.0+
   with bootloader exception) and Nuitka's constants-blob tags (AGPL-3.0 + runtime exception).
   I propose to implement both readers ourselves from the layout facts (struct formats, tag
   bytes), copying no code, and to confirm every fact on blobs from our own builds -- for
   Nuitka, with the tag table derived from our builds rather than read from the header by a
   generator. Acceptable, or should Nuitka stay detection-only?
3. **Version scope.** Proposed: recognise every 3.x magic (3.0-3.16 pre-releases), decode 3.0-3.14,
   corpus 3.8-3.14 (3.14 is released and 2608.12853 sees it on PyPI). Python 2.7 too?
4. **`.py` routing.** The router identifies by content, never by extension. A script has no
   magic: accept a `#!...python` shebang or a successful `compile()` of a text file as the
   signal (cost: every text file compiled once), or allow `.py` / `.pyw` as an extension hint?
5. **Whose call sites.** Report calls in bundled third-party packages (urllib3, botocore) with
   their module, alongside the app's own -- or the app's own modules only? And mark the
   interpreter's and bundled native libraries' algorithms as "runtime-provided" rather than
   dropping them?
6. **Builds.** WSL installs listed in section 5 (uv + seven interpreters, libraries, PyInstaller,
   Nuitka) and Windows-host PE builds: go ahead when the plan is approved? Mach-O: fetched real
   builds only?
7. **Nuitka exact values via Ghidra** (`--ghidra`, resolve `mod_consts[N]` to the blob): in this
   module or a later one?
8. **Schema.** Add `ParamSpec.keyword` and a `store` fact kind (needed), and new fields
   `memory_cost` / `parallelism` for scrypt and Argon2 (today only `iterations` exists)?

## 8. Decisions (2026-11-09)

The user approved the full scope ("fix everything"); the answers to section 7:

1. paramiko and jwcrypto: a few rules written by hand from their public documentation (API and
   keyword names only); no KB row, code or text from them is used.
2. PyInstaller and Nuitka readers implemented by us from the layout facts, copying no code;
   every fact confirmed on our own builds.
3. (Amended 2026-11-09, user approved: 3.15.2 is released, so 3.0-3.15 decoded and corpus
   3.8-3.15.) Python 3 only: every 3.x magic recognised, 3.0-3.14 decoded, corpus 3.8-3.14. A 2.x `.pyc`
   is reported as unsupported.
4. `.py` routing: a `#!...python` shebang or a successful `compile()` of a text file; the
   extension only as a hint, never the signal.
5. Call sites in bundled third-party packages are reported with their module, alongside the
   app's own. The interpreter's and bundled native libraries' algorithms are marked
   "runtime-provided", not dropped.
6. Builds: the exact install list goes to the user for approval before anything is installed;
   Mach-O from fetched real builds only.
7. Nuitka exact values via Ghidra: a later module. This one reads the constants blob
   (per-module candidates).
8. Schema, additive: `ParamSpec.keyword`, a `store` fact kind, fields `memory_cost` and
   `parallelism`.

## 9. Measured (2026-11-09)

### 9.1 API coverage (5.1)

`scripts/param_api_coverage.py`, the 300 permitted KB decision points (20 libraries): **198 read
by a rule, 102 explained, 0 missing** (target met; test-asserted in `test_python_rules.py`).
`cmac.CMAC` moved from read to explained during measurement: its argument is the block cipher, and
the KB rule had read it as a hash (9.4).

### 9.2 Bytecode reader against each CPython's own `dis` (5.2)

`crypto-bench/studies/pyparams/xcheck_oracle.py` (run by each interpreter in WSL on its own
standard library) and `xcheck_compare.py` (our reader on the same `.pyc` bytes). Per instruction:
opcode name, argument, the resolved name / constant / jump target (by `dis`'s own tables), and
the line (`starts_line` to 3.12, `line_number` from 3.13). Every object agrees:

| CPython | stdlib files | code objects | instructions |
|---|--:|--:|--:|
| 3.8 | 703 | 20,034 / 20,034 | 818,318 / 818,318 |
| 3.9 | 712 | 20,460 / 20,460 | 839,607 / 839,607 |
| 3.10 | 718 | 20,756 / 20,756 | 885,180 / 885,180 |
| 3.11 | 734 | 21,117 / 21,117 | 979,780 / 979,780 |
| 3.12 | 686 | 19,828 / 19,828 | 864,558 / 864,558 |
| 3.13 | 633 | 19,498 / 19,498 | 882,194 / 882,194 |
| 3.14 | 655 | 20,726 / 20,726 | 985,873 / 985,873 |
| 3.15 | 694 | 21,854 / 21,854 | 1,052,854 / 1,052,854 |
| **all** | 5,535 | **164,273** | **7,308,364** |

The interpreters are python-build-standalone builds without `Lib/test`. Differences seen on the
way were all in the comparison, none in the reader: 3.11's `dis` resolves only `LOAD_CONST`
(`KW_NAMES` shows `<unknown>`; the oracle then reads its own `co_consts`); 3.13+ `line_number` is
the line of the range holding the instruction (`None` in exception cleanup), not the last line
start; 3.14+ constant slices are a record in our reader; `repr` of a string follows the running
interpreter's Unicode database (U+1C89 is printable from Unicode 16), so strings compare by
`ascii()`. 3.0-3.7 (no interpreter in WSL): not cross-checked.

### 9.3 Accuracy on ground truth (5.3)

`crypto-bench/studies/pyparams/`: 12 programs x CPython 3.8-3.15 x {pyc timestamp, pyc unchecked
hash, PyInstaller 6 onefile, onedir} (ELF), Nuitka 4.3.5 onefile + standalone for 4 programs x
3.10 / 3.12 / 3.13: **408 artifacts**, all scanned end to end by the CLI (`score.py`; in a
bundle only module `app` is scored). Verdicts per `truth.toml` expectation:

| form | expectations | exact | found | wrong | missed |
|---|--:|--:|--:|--:|--:|
| pyc (timestamp) | 768 | 768 | 0 | 0 | 0 |
| pyc (unchecked hash) | 768 | 768 | 0 | 0 | 0 |
| PyInstaller onefile | 768 | 768 | 0 | 0 | 0 |
| PyInstaller onedir | 768 | 768 | 0 | 0 | 0 |
| **pyc + PyInstaller** | **3,072** | **3,072 (100%)** | 0 | **0** | 0 |
| Nuitka onefile (candidates) | 24 | 24 | -- | 0 | 0 |
| Nuitka standalone (candidates) | 24 | 24 | -- | 0 | 0 |

Identical on every Python version. `value = "runtime"` (p10) is exact only when the call is
reported with no value; `"absent"` (p12, a hash reached through a dict) only when no call site is
reported. Nuitka (decision 7) is scored on named references: an expected algorithm / hash / curve
name among the program's candidates; numbers, TLS version bounds, `runtime` / `absent` are not
applicable to candidates (n/a, not counted: 39 of 63 per form). The encrypted PyInstaller 5.13
sample did not build (open).

Before the fixes in 9.4 the first pass gave, on the pyc forms, 94% exact, 2% wrong (CMAC named
AES) and 4% missed; Nuitka gave no program candidates at all.

### 9.4 Fixed while measuring

- **Inventory gaps.** TLS settings with no algorithm hint in the KB (`SSLContext(protocol)`,
  `set_ciphers`, pyOpenSSL / M2Crypto version and cipher calls: 9 rules) were read but attached
  to no asset; the generator now names them TLS. sonar's `NEW_CMAC` read the cipher argument as
  "the algorithm" and renamed CMAC to AES: withdrawn, and the KB rule (which read it as a hash)
  replaced (`py.pyca.cmac`); AES stays its own call site, as for mbedTLS. An object passed into a
  call with an algorithm now takes it (`params/bytecode_report.link_algorithms`): the
  `modes.GCM(iv)` nonce size reaches AES. A call whose read argument is passed but unknown
  (`hashlib.new(sys.argv[3])`) was dropped; it is now listed as unclassified with its raw
  arguments (all bytecode languages) -- which surfaced a JVM gap: DEX varargs
  (`setBlockModes("GCM")`) are not read (test-pinned).
- **Nuitka 4.3.5.** The constants blob ends with a padded terminator (CPython 3.12 / 3.13) or zero
  padding (3.10), and short strings (`"prime256v1"`) are stored as identifiers: the walker
  rejected the blob, and curve texts were not matched. Both fixed, with unit tests.
- **Speed.** A PyInstaller bundle's native libraries dominated the scan (110 s for one bundle):
  `native/metadata.name_offset` (a full-file search per name, thousands per library) now uses a
  per-binary index, and `native/instruction_constants` prefilters with one YARA pass instead of
  ~425 `bytes.find` passes. 56 s for the same bundle, identical output (checked against the old
  code on real libraries; 726 native tests unchanged).
- **Scorer** (not the scanner): bytecode addresses are per code object, so the caller is part of
  a call site's identity; a bare `.pyc`'s module is named after the file.

### 9.5 Real artifacts (5.4, first round)

Release builds, each confirmed PyInstaller when fetched (2026-11-09), scanned end to end:

| artifact | Python modules read | call sites | unclassified (value not in the binary) |
|---|--:|--:|--:|
| yt-dlp 2026.10.26, Linux x86-64 | 56 units, 0 failed | 88 | 0 |
| yt-dlp 2026.10.26, Windows x64 | 53 units, 0 failed | 78 | 0 |
| borg 1.4.5, Linux x86-64 | 7 units, 0 failed | 16 | 1 |
| mitmproxy 12.3.1 `mitmdump`, Linux x86-64 | 33 units, 0 failed | 82 | 7 |

Every unclassified call is a run-time choice, correctly not guessed: `hashlib.new(name)` (borg
`ItemFormatter.hash_item`, ldap3 `hashed`, wheel), `hashes.Hash(cert.signature_hash_algorithm)`
(ldap3 Kerberos channel binding), aioquic's key schedule. Call sites come from the application and
its bundled packages (yt_dlp, secretstorage, websockets, requests, aioquic, ldap3, werkzeug ...).

Fixed from this round (each with a regression test): pyca `hashes.Hash(SHA256())` named no
algorithm (KB and sonar read the argument as a hash *parameter*) and attached to nothing
(`py.pyca.hash`); PyInstaller's `base_library.zip` (the interpreter's boot standard library) was
sent to the jar reader and reported as a class parse failure (now noted in the bundle detail, not
scanned); CPython's `ssl.pyc` holds the PEM header as a string constant and was reported as a
failed certificate (a PEM block must now start a line); and, scanner-wide, any binary holding the
int32 -5 (`fb ff ff ff`, the bare Go 1.2 pclntab magic) was reported as a Go binary with stripped
metadata -- libcrypto, libpython, zlib in every bundle; detection now needs the pclntab header
(all 40 Go corpus binaries still detected). After the fixes the four artifacts carry no false
gaps. Still to run: AWS CLI v2, Electrum, source-less wheels.

### 9.6 Open

5.4 remaining artifacts (AWS CLI v2, Electrum, source-less wheels); the
bench's 75 Python inputs re-scored (baseline 0 / 141, 34 FP); the PyInstaller 5.13 encrypted-PYZ
sample; the Windows PE subset (host installs H1-H4); 3.0-3.7 cross-check.

## Sources

- CPython magic numbers: https://github.com/python/cpython/blob/main/Include/internal/pycore_magic_number.h
- PyInstaller `readers.py`, `pyimod01_archive.py`, `COPYING.txt`: https://github.com/pyinstaller/pyinstaller
- Nuitka constants blob: https://nuitka.net/apidoc/constants__blob__spec_8h_source.html,
  https://nuitka.net/apidoc/HelpersConstantsBlob_8c_source.html; licence: https://github.com/Nuitka/Nuitka
- nuitka-extractor: https://github.com/extremecoders-re/nuitka-extractor; binary refinery
  `xtnuitka`: https://binref.github.io/units/formats/archive/xtnuitka.html
- pyinstxtractor: https://github.com/extremecoders-re/pyinstxtractor; pyinstxtractor-ng:
  https://github.com/pyinstxtractor/pyinstxtractor-ng; xdis https://github.com/rocky/python-xdis;
  decompyle3 https://github.com/rocky/python-decompile3; uncompyle6
  https://github.com/rocky/python-uncompyle6; pycdc https://github.com/zrax/pycdc
- PyLingual: https://github.com/syssec-utd/pylingual,
  https://computer.org/csdl/proceedings-article/sp/2025/223600a052/21B7QZB86cg
- Beyond Source (Chen, Xie, Li): https://arxiv.org/abs/2608.12853
- LICMA (Wickert et al.): https://arxiv.org/abs/2109.01109
- Koutsokostas, Patsakis: https://arxiv.org/abs/2105.00565
- sonar-cryptography Python rules: https://github.com/cbomkit/sonar-cryptography/tree/bee9964/python
- CodeQL Python crypto: https://github.com/github/codeql/tree/main/python/ql/lib/experimental/cryptography
