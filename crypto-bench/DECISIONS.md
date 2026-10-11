# DECISIONS

Every judgement call, with the reason.  Spec rule 1 (ground truth never comes from a tool) shapes most of them.

## D1  Ground truth is written by the generator, from the template that writes the input
Small programs are composed from snippet tables (`generators/native/snip_*.py`).  A snippet carries (a) the C body that really
calls the primitive and (b) the findings that call implies.  The evidence string is the generated file:line of the call.  Libraries
are described by their own build-time listing (`openssl list ...`, `gcry_*_algo_name`, `nettle_get_ciphers()`, `testwolfcrypt`,
`BOTAN_HAS_*` in `build.h`, active `MBEDTLS_*_C` in the config, `ls include/sodium/crypto_*.h`, `OQS_*_alg_identifier`).  No detection
tool is ever run to create or "correct" ground truth.  `tests/test_ground_truth.py` checks that no derivation/evidence string cites a
detection tool; corrections go in `ground_truth/CHANGELOG.md` with a reason.

## D2  Vocabulary: three levels, resolver instead of a flat alias list
`vocabulary/algorithms.yaml` is generated (`vocabulary/build_vocab.py`) so spellings are systematic.  Each record has family (level 1),
algorithm (level 2) and params (level 3: mode, key_bits, curve, padding, hash, group).  `scorer/vocabulary.py` resolves exact aliases,
punctuation-insensitive spellings (`aes256cbc`), JCA transformations (`AES/CBC/PKCS5Padding`), signature pairs (`SHA256withRSA` gives
SHA-256 and RSA) and dash-separated compounds.  Key size is a parameter for RSA/DSA/DH (algorithm "RSA", params key_bits) but part of
the algorithm for AES/Camellia/ARIA ("AES-256"), matching the spec's examples (RSA-2048-OAEP is a parameter-level identity, AES-256 is
an algorithm-level identity).  HMAC and PBKDF2 keep the hash as a parameter.

## D3  Scoring semantics (`scorer/matcher.py`, proven in `tests/test_matcher.py`)
* Findings are de-duplicated on both sides before matching.
* Levels 1 and 2 compare sets; level 3 is a one-to-one bipartite matching (no finding is credited twice).
* Hierarchical credit: a coarse report ("AES") is a level-1 hit; at levels 2 and 3 it is neither a hit nor a false positive, and the
  expected item stays a miss.  A *wrong* value (RSA-1024 for RSA-2048) is a false positive and a miss at level 3.
* Names the vocabulary cannot place are *unmapped*: listed and counted, excluded from precision, shown in every table.
* `must_not_report` hit: one false positive at each level (it matches nothing) plus `decoy_hits += 1`, `decoy_penalty += 2`
  ("counts double in a separate metric").  `config_disabled` findings behave as implicit decoys.
* `also_present`: real contents the ground truth does not score (rest of a statically linked library); matching findings are ignored.
  This makes static-program scoring lenient on precision; it is used only where the library itself tells us the content.
* `usage: non_security` can be scored in or out (`Matcher(non_security="exclude")`).
* Ratios with a zero denominator are `None` (printed `-`), never 1.0.
* Usage accuracy is over matched findings whose expected usage is `called` or `linked_only`; a tool that reports no usage is counted
  in the denominator but not in `reported`, so "does not distinguish" is visible.

## D4  Fairness (spec 8.3)
An input is in a tool's scope iff the tool's claimed categories intersect the input's `categories` (and the input type is one the
tool processes at all, `accepts`).  Coverage = processed / in-scope; errors, timeouts and size-skips are separate counters and never
become zero findings.  The report prints the coverage matrix before any aggregate.  There is deliberately no overall ranking.

## D5  Native inputs, variation axes and what is not covered
Programs: x86-64 gcc -O2 for every program (dynamic and static, unstripped and stripped); every third program also clang and
-O0/-O3/-Os; the first program of each library is built for every library variant (AArch64, ARMv7, i386, hardware crypto off, LTO).
Library variants: see `generators/native/libs.py` `DEFAULT_MATRIX`.  AArch64/ARMv7/i386 are cross-compiled with the Ubuntu gcc cross
toolchains, so clang is x86-64 only.  Not produced locally: Mach-O (no SDK; ld64/osxcross unavailable), MSVC-built PE, NativeAOT, O-LLVM/Tigress,
commercial obfuscators, Tink (Bazel), NSS/GnuTLS (deep dependency chains), RISC-V/MIPS cross.  See "Known gaps".

## D6  Library listing as ground truth, and the permissive `also_present`
For a *library* input the ground truth is the library's whole self-listing at `usage: present`.  For a *statically linked program* only
the called/linked-only algorithms are expected; the rest of the library's listing is `also_present` because the linker pulls whole object
files (OpenSSL 3 pulls its default provider) and we cannot know the exact subset without a tool.  Dynamic programs do not carry that
field: nothing of the library is inside them.

## D7  Reproducibility
Compiles use `SOURCE_DATE_EPOCH=1700000000`, `-ffile-prefix-map`, `-fno-ident`, `-g0`, `-Wl,--build-id=none`.  Programs are bit-for-bit
reproducible given the cached library builds (`make verify`).  Library builds are *not* declared reproducible (some objects embed build
paths/timestamps; OpenSSL honours SOURCE_DATE_EPOCH only partly): the manifest says `reproducible: false` with a note and `make verify`
lists them separately.  Certificates, SSH/GPG/PuTTY keys and keystores contain random key material, so they are `reproducible: false`; their
ground truth is invariant under regeneration (`make verify` compares ground truth for those).

## D8  Where things run
Host: Windows 11, Git Bash/PowerShell, Python 3.12 (.venv at repo root), JDK 17, .NET SDK 8.  WSL Ubuntu 24.04 for everything Linux
(gcc 13, clang 18, cross gcc, mingw-w64, Go, Rust, upx, squashfs-tools, yara).  Third-party detection tools live in `/root/benchtools` in WSL
(`tools/install_linux_tools.sh`) except `yara-python` and the findcrypt rules (Windows, `tools/install_windows_tools.ps1`) and cbom-scan
(repo `.venv`).  Docker Desktop is installed but its engine was not running; nothing depends on it.  The WSL VHDX was moved to
`E:\wsl\Ubuntu` during this work because the C: drive filled up and the root filesystem went read-only (disk I/O errors); that is a change to
the user's WSL setup.

## D9  Weaknesses
`vocabulary/weaknesses.yaml` lists the weakness identifiers with the public rule that makes each a weakness.  Ground truth takes the
condition from the generating command or config text (e.g. `-md5`, `-newkey rsa:1024`, `MinProtocol TLSv1`), never from a tool.

## D8b  Tool adapters never fabricate
`Adapter.available()` returns (bool, reason).  An adapter that cannot run here is listed as unavailable with the reason; no output is ever
synthesised.  Raw tool output is stored verbatim (`results/<run>/<tool>/*.raw.json`) and normalisation is re-applied at scoring time.

## Known gaps
Maintained in `tests/known_gaps.txt` (each spec section 4 algorithm that appears in fewer than three ground-truth files, with the reason)
and summarised in the report README section.

## D10  Generators and what each cannot do
* **Go** (`generators/go`): official toolchains 1.15.15, 1.18.10, 1.21.13, 1.23.12, 1.26.8; stdlib plus golang.org/x/crypto (version pinned per toolchain);
  linux/amd64 always, windows/darwin/arm64 and cgo on every third program.  Go 1.24+ links the FIPS-140 module; its extra algorithms are not
  listed in `also_present` because we cannot enumerate them without a tool (tag `go-fips140-module` marks those inputs).  Darwin builds are real Mach-O
  produced by the Go linker (no SDK needed); this is the only Mach-O we can produce.  No Mach-O from C (no SDK/osxcross).
* **Rust**: distro rustc 1.75 only (no rustup toolchains); crates pinned with `=x.y.z`; release/debug, stripped or not.
* **JVM**: OpenJDK 17 only, so `--release` 8/11/17 (21 is a gap, `javax.crypto.KEM` is a gap); BouncyCastle 1.80 for the lightweight API and PQC classes;
  ProGuard 7.5 renaming/shrinking only (ProGuard has no string encryption: the "string encryption on" variant is a gap).  Fat jars carry the BC listing derived
  from the jar's own class names as `also_present`.
* **Android**: build-tools 34 (d8, aapt2, zipalign, apksigner), android.jar 34, R8 8.5; APKs min SDK 21 and 34; the arm64-v8a JNI library is built with the Ubuntu
  AArch64 glibc toolchain (content, not runnability, matters).  AAB output is not produced (bundletool + proto resources not attempted).  The APK signing
  certificate (RSA-2048, SHA-256) is part of the ground truth of every APK.
* **.NET**: SDK 8.0.400 on Windows; net48 (reference assemblies from NuGet), net6.0, net8.0; single-file and ReadyToRun publish.  NativeAOT needs the MSVC linker and
  .NET 10 types need a .NET 10 SDK: both are gaps; Obfuscar was not run.
* **Windows PE**: mingw-w64 only (x86-64 and i686, EXE and DLL); CNG/CAPI/NCrypt identifiers are real; clang-cl/MSVC and PDBs are not available; system DLLs are
  reference-only (`ground_truth/reference_only_windows_binaries.json`).
* **Python**: scripts, `.pyc`, PyInstaller one-file and Nuitka one-file; the bundled interpreter's OpenSSL is declared `also_present` by family.
* **Adversarial**: UPX 4.x on ELF, source-level control-flow flattening written for this benchmark (NOT O-LLVM/Tigress), XOR-encoded tables, computed / stored /
  immediate constants.  Every constant is computed from its definition; the BLAKE2 sigma permutation is parsed from the vendored libsodium source.  Output of each
  custom implementation is checked against a reference implementation at generation time and failures are not emitted.
* **Archives**: no container engine: OCI layouts and docker-save tars are written by script (blobs, manifests, whiteouts).  `.msi` is not produced.  The `.apk`
  (Alpine) is unsigned.  Deleted-layer content is a decoy (merged filesystem is the truth).

## D11  Automation and caching (`python runner.py benchmark`)
Results are cached per (adapter name + version string + size limit + categories, input sha256) in `results/cache/`; the cbom-scan version string carries the scanner git sha and a
`+dirty` flag (tracked changes outside `crypto-bench/`), so a scanner change invalidates exactly cbom-scan's cache. `--scanner-ref` checks a git ref out as a worktree and points the adapter at it
through `PYTHONPATH`. capa is capped at 400 stratified inputs per run (about 40 s per binary) unless `--no-caps`; testssl.sh at 30. The determinism check runs 40 inputs per tool twice (`--det-sample`).
Scoring never re-runs tools: `runner.py rescore <run>` re-normalises stored raw output, so adapter-mapping or matcher fixes can be re-scored for free.

## D12  Scorer refinements made after the smoke run (rules, not ground truth)
A family-level report ("Camellia", "ML-KEM") is neutral when `also_present` lists any member of that family; components (curves, Keccak) are neutral when the library lists the algorithm that contains them.

## D13  Tools that cannot be scored here, and why
MobSF needs a server (Docker engine is not running).  cve-bin-tool aborts with `EmptyCache` without a multi-GB NVD database.  CryptoGuard 04.05.03 runs on JRE 8 but throws a NullPointerException on every
jar this benchmark produces.  syft and cve-bin-tool report libraries only, so their algorithm precision/recall is meaningless: read the library/version table.  CryptoAnalysis reports rule violations, so its
recall on correct usage is structurally low.  ssh-audit/sslyze/testssl.sh run in a live lane (loopback sshd/nginx started from the input config); configs the local OpenSSH/OpenSSL reject are recorded as tool errors.
