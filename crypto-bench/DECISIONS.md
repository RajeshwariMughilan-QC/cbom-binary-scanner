# DECISIONS

Every judgement call, with the reason.  Spec rule 1 (ground truth never comes from a tool) shapes most of them.

## D1  Ground truth is written by the generator, from the template that writes the input
Small programs are composed from snippet tables (`generators/native/snip_*.py`).  A snippet carries (a) the C body that really
calls the primitive and (b) the findings that call implies.  The evidence string is the generated file:line of the call.  Libraries
are described by their own build-time listing (`openssl list ...`, `gcry_*_algo_name`, `nettle_get_ciphers()`, `testwolfcrypt`,
`BOTAN_HAS_*` in `build.h`, active `MBEDTLS_*_C` in the config, `ls include/sodium/crypto_*.h`, `OQS_*_alg_identifier`).  No detection
tool is ever run to create or "correct" ground truth.  `tests/test_ground_truth.py` checks that no derivation/evidence string cites a
detection tool; corrections follow D17.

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
**Two scanners only (2026-11-17):** `bin-analyzer` (our cbom-binary-scanner as shipped: the `qdrishti/bin-analyzer` image, called over HTTP
`POST /scan` as QDrishti calls it, scored on its own detailed CycloneDX 1.7 CBOM) and `qdrishti-binary` (QDrishti's `binary-scan`, scored on
the CBOM it emits, including parameters it writes as properties: `key_size`, `cbom:crypto:hashFunction`, `cbom:crypto:mode/padding/curve`).
The other ten adapters (capa, yara-findcrypt, signsrch, cbomkit-theia, CryptoAnalysis, CryptoGuard, MobSF, ssh-audit, sslyze/testssl.sh,
syft, cve-bin-tool) and their install scripts were removed; they remain in git history.  Results from earlier runs stored under `cbom-scan/`
are read as bin-analyzer results by the CSV export (same scanner, local checkout).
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
(gcc 13, clang 18, cross gcc, mingw-w64, Go, Rust, upx, squashfs-tools).  The two scanners: bin-analyzer in Docker Desktop
(`qdrishti/bin-analyzer` image, container `crypto-bench-bin-analyzer` on 127.0.0.1:8200, Ghidra cache in volume `crypto-bench-ghidra-cache`),
qdrishti-binary from the QuantShield checkout on Windows.  The WSL VHDX was moved to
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

## D14  cbomkit-theia adapter r2: scope from its own plugin list, and invocation the tool documents
The r1 adapter scored theia on inputs it never claims and invoked it in ways that hid real findings; all of it was our error, found by
reading theia v1.1.2's `--help` and plugin sources.  r2 rules (`adapters/cbomkit_theia.py`):
* Scope (new `input_filter` hook in `scorer/scoring.in_scope`): certificates, keys, keystores and SSH keys (certificates and secrets
  plugins); configs only under `configs/openssl/` (the opensslconf plugin); containers only OCI / docker-save image archives
  (`cbomkit-theia image oci-archive:` / `docker-archive:`).  `dir` mode does not unpack .deb/.rpm/.zip/firmware, and the javasecurity
  plugin only verifies components of an input BOM (it adds nothing to an inventory), so java.security inputs are out of scope.
* Staging: an OpenSSL config is copied as `openssl.cnf`, the only file name the plugin recognises.
* Normalisation (`adapters/cbom_common.read_cbom`): a related-crypto-material component with no `algorithmRef` (theia's keys,
  e.g. name `RSA-2048`, size 2048) is a finding named after the component, `size` as key_bits.  Generic names (`private-key`,
  `pkcs12-file`) carry no algorithm and are dropped.  opensslconf settings arrive as properties: `MinProtocol`/`MaxProtocol` are
  translated to the TLS versions they enable (max defaults to 1.3); `CipherString` is not expanded.
* theia v1.1.2 panics (`index out of range [-1]`) on `containers/docker/save_style.tar`, which our script writes; recorded as a tool error.
* The re-run amended `run_20261019_114536_all-but-capa` in place (raw links removed first, then `runner.py run` + `rescore`).  The
  pre-fix `cmd_run` overwrote that run's `meta.json`; label/start/wall were restored from the old report, the rest is noted as lost in
  `amendments`.  `cmd_run` now merges into an existing run's metadata.

## D15  Library listings no longer drop items silently; adapter-classified labels are not "unmapped"
* `generators/native/libnames.py` mapped listing items it had no entry for (or an empty entry written while the vocabulary lacked the
  algorithm) to nothing, so they never reached `unmapped_library_names.json`.  Crypto++, LibTomCrypt, Botan (including ML-KEM/ML-DSA),
  libsodium and mbed TLS ground truth was missing algorithms the library lists.  Unknown items now become `unlisted:<name>` (cannot resolve,
  recorded as unmapped); 41 vocabulary records were added; `generators/native/relist_gt.py` re-derived 1,231 files through the same path
  as `programs.py` (2026-10-19).  The OpenSSL/LibreSSL part of that change is plain drift: the vocabulary
  had gained names after those files were generated.
* signsrch labels that name an algorithm in words its token rules cannot reach are mapped by whole-label rules (`LABELS`): `md5zero`
  (MD5 of the empty string), `Misty md5const` (the MD5 sine table), the RFC 2409 Oakley groups (DH MODP-768/1024).  Each was checked
  against the signature's data bytes in `signsrch.sig`.
* An adapter may define `classify_unmapped(name)`.  Names it classes as `non-crypto` (compression, encoding, media tables) or
  `crypto-no-algorithm` (hash padding, a prime table, a CryptoAPI import name) leave the `unmapped` count and get their own report
  columns.  They stay unscored either way; the split only stops a general-purpose scanner from looking like it emits unknown crypto names.

## D16  What "present" means (the definition every ground-truth label and correction follows)
Written 2026-10-19, before any further correction, because most disputed labels were disagreements about this definition, not typos.
A label states a fact about **the file**, never about what a tool can see.
* `called` - the file's own code invokes the algorithm on a path that runs (a call in `main`'s reachable code, an import used by such a call).
* `linked_only` - the file contains the algorithm's code, or a reference to it (an import, an address), on no path that runs: dead helpers
  kept at -O0, an address stored but never called.  Scored as expected; usage accuracy separates it from `called`.
* `present` - a library file implements the algorithm (library inputs; the library's own listing, restricted to what the file contains).
* `also_present` - implementation code that is in the file but cannot be enumerated exactly; not scored either way.  Every entry must be
  backed by a fact of the file (linked object, defined symbol), not only by the library's general listing.
* **Not in the file** - an algorithm a dynamic dependency could provide but the file neither implements nor references.  Not expected and
  not neutral: reporting it as an asset of this file is a false positive.
Sources, in order of authority: generated source (called vs not), the file itself (dynamic imports, defined symbols of the unstripped twin,
linker map), the library's own listing (what a library can contain).  Where they disagree the case goes to blind adjudication (D17); no
label is changed because a tool reported or missed it.

## D17  One answer key, and how a correction is allowed in
* **2026-11-17: the versions were merged into one answer key.**  Until then v1 was frozen in `ground_truth/{public,holdout}` and every later
  correction was an overlay (`ground_truth/v2/`, `ground_truth/v3/`, `vocabulary/algorithms.v2.yaml`, selected by `CB_GT_VERSION`).  The
  overlays were applied in order (v1 -> v2 -> v3) into `ground_truth/{public,holdout}`; all 6,062 records were then checked against the
  sha256 of their input (0 mismatches: the inputs already were the v3 build, D19).  `algorithms.yaml` is now what `algorithms.v2.yaml` was
  (`build_vocab.py` always adds the D15 listing entries).  The overlays, `CHANGELOG.md` and `tools/stage_release.py` were deleted; a copy of
  the overlays and of the old v1 files is in `E:/QClairVoyance/crypto-bench-backup-20261117/` (outside the repo).  `CB_GT_VERSION` and
  `rescore --gt` are gone; reports name the key "current".
* What this replaces: v2 (D15 listing correction) and v3 (D19 regenerated programs) are now simply the answer key.  The D17 caution still
  holds for anyone comparing with numbers published before this date: v2 favoured our scanner on library listings because (a) it was found
  only through false positives, (b) `also_present` can only remove false positives, (c) a few mappings are conventions (Botan `MODE_*`,
  libsodium generic APIs), (d) the scanner's name tables and the libraries' listings share a source.
* **Admission rule for any further correction**: it follows D16; it is decided by a rule written before its effect is computed and applied
  to the whole benchmark; candidates come from the file-fact checker (`tools/gt_check.py`, both directions) and from a random sample, never
  only from one tool's errors; a person adjudicates without seeing which tool raised the case (`tools/audit_sample.py`).  The correction is
  made in place, and its rule and effect are written here (there is no separate changelog).
* **Holdout**: on 2026-10-19 holdout answer keys and per-input holdout results were read while diagnosing (e.g. the Crypto++ library key).
  The holdout is no longer blind; a fresh holdout must be generated before holdout numbers are published.

## D18  File-fact check of the native programs (2026-10-19, `tools/gt_facts.py` + `tools/gt_check.py`; same counts for v1 and v2)
Facts come from the files (readelf/nm), the library archives, and the generated sources after the C preprocessor with the library's
headers (so header macros such as Nettle's `nettle_` renames or LibreSSL's `EVP_PKEY_CTX_set_rsa_oaep_md` are resolved).  No tool output.
* **C2, 230 inputs - linked-only variant broken at -O2 (generator bug).**  `programs.compose` writes
  `volatile void *linked_only_sink = (void *)X;`: the pointee is volatile, the variable is not, so -O2 deletes the store and the reference.
  All 358 linked-only programs are -O2; in 230 the reference is absent, in the other 128 the symbol is present only because other code in
  the file uses it.  Their `linked_only` expectations are not facts of the files.  Fix: `void * volatile linked_only_sink`, rebuild them.
* **C3, 73 inputs - dead preamble helpers at -O0 (generator bug).**  Unused `static` helpers of the snippet preamble stay in -O0 builds and
  import library APIs (e.g. `ECDH_compute_key`, `RSA_generate_key_ex`) that ground truth does not list; under D16 they are `linked_only`
  content.  Fix: emit only the helpers a program uses.
* **C1, 12 inputs - Argon2 "dyn" programs are statically linked** (the build has no shared libargon2; the link falls back to the archive).
  Fix: build a shared library or drop the dyn cells.
* **C4, 92 inputs - LibTomCrypt static programs list `also_present` items whose objects are not linked.**  The 131,190 `also_present`
  entries of the other libraries cannot be checked from symbols (their listings do not name object files); that needs linker maps.
* Not checkable: C2 under LTO (library code inlined, symbols removed).
These are candidates; generator fixes change inputs, so they follow D17 (rule written first, logged, affected inputs re-run only).

## D19  Generator fixes, linker maps, answer key v3 (2026-10-19)
* Fixes (from D18, decided by rule, not by any tool's score): the linked-only sink is `void * volatile` (the reference now survives -O2);
  the snippet preamble keeps only the static helpers a program uses (`programs.preamble`); Argon2 gets `libargon2.so -> libargon2.so.1`
  (its Makefile installs only the versioned name, so `-largon2` silently took the archive); every static link writes a GNU ld map
  (`-Wl,-Map`), the file fact behind `also_present`.
* The rebuild ran into a staging release (`build/release2`, `BENCH_INPUTS/BENCH_GT_DIR/BENCH_PARTS_DIR`), never into v1.  Result: 590
  program binaries changed (224 -O0 programs that lost dead helpers, 358 linked-only programs, the Argon2 dyn programs); 1,849 are
  byte-identical, so their cached tool results stay valid and only the 590 are re-run.  `tools/stage_release.py` wrote answer key **v3** =
  v2 + the regenerated program records: the 590 changed binaries keep the same expected findings (now true of the files); 1,322 records
  differ only in evidence line numbers (the preamble got shorter); 12 gain the `library-version` category that the current generator
  gives static programs (v1 drift).  `also_present` is carried over from v2 (it depends only on the library listing).
* Loader: overlays stack in version order (v1 -> v2 -> v3); a version without its own vocabulary uses the newest earlier one.
* Linker-map facts (`tools/gt_linkfacts.py`): every static program's linked archive members, each traced to its source path in the pinned
  tarball (OpenSSL perlasm `.pl` and `.c.in` templates included).  Unresolved and accepted: libtommath/libgpg-error helpers (not
  cryptography) and OpenSSL's `sha256-<arch>` objects (generated by the sha512 perlasm script).  `gt_check` C4/C5 map source-path tokens
  to vocabulary families: family level only, with known noise both ways (OpenSSL `xcbc_enc.c` is DESX but the vocabulary reads `xcbc` as
  XCBC-MAC; `slh_xmss.c` is SLH-DSA's internal tree, not XMSS; spellings like `whrlpool`/`whirl` do not resolve).  C4/C5 rows are therefore
  adjudication candidates, never automatic corrections.

## D20  Real-world corpus (selection rule fixed before any scan; `realworld/select_corpus.py`)
Debian 13 "trixie" 13.7 main/amd64 from snapshot.debian.org 20261001T000000Z (Packages.xz sha256 7778d3e3...; Release sha256 ed56aac4...),
popularity from popcon by_inst (sha256 f04ff2b3...).  216 packages: A = 120 most-installed packages depending on a cryptographic library,
B = 40 most-installed Go/Rust-built packages, C = 16 cryptographic libraries (OpenSSL 3.5.7 with ML-KEM/ML-DSA, GnuTLS, NSS, libgcrypt,
Nettle, libsodium, mbed TLS, wolfSSL, Botan 2/3, Crypto++, LibTomCrypt, Argon2, BLAKE2), D = 40 random packages (seed 20261019, base rate).
Bookworm was dropped before selection because it is now oldstable.  There is no answer key: tools are compared by agreement and a blind,
sampled verification of their disagreements.

## D21  Blind audit of answer key v1 (2026-10-19, `audit/v1/random_sample.csv`, `tools/audit_score.py`)
Auditor: a separate model (Claude Sonnet) in a fresh context with no access to tool outputs, reports, adapters, scorer, this file or the
scanner source, and no detection tool; it judged each item against the file (readelf/nm/objdump, generated source, openssl/keytool) under
D16.  Not a human audit; reported as such.  208 inputs, stratified random sample of the public split, seed 20261019.
* **Item error rate 5.4% (95% CI 4.1-7.0%)** of 962 judged items (2 unsure); **15.4% of inputs (11.1-20.9%)** have a wrong or a
  missing item; 130 missing items found.  45 of the 52 wrong items are one file: `libhogweed.a` gets the whole Nettle listing although it
  holds only the public-key half (generator bug: a multi-archive library's listing is applied to every archive).  Without it the item
  error rate is about 0.7%.
* Independent confirmation, found blind: the linked-only references missing from the files (D18 C2; fixed in v3), and the library
  listings missing items in LibTomCrypt, libsodium and mbed TLS (exactly the v2 corrections).
* New and still open: OpenSSL 1.1.1 and libgcrypt library listings miss items (matches linker-map C5); a JVM snippet whose `Hash-DRBG`
  call compiles to nothing; PKCS#12 keystores omit their PBE/MAC algorithms; mbed TLS and container answer keys omit OS-RNG behind
  entropy/keypair calls.
* Definition question raised by the auditor (to settle before v4): internal primitives of a called algorithm (SHA-512 inside Ed25519,
  OS-RNG behind key generation) and instantiation-only "calls" (a fetch-and-free with no computation).  Proposed rule: the algorithm the
  call names is expected; its internal components are neutral (as the scorer already treats curves and the Keccak permutation).

## D22  Release 2 run (2026-10-19/20, `results/run_20261019_192116_release2-gtv3`, report `report/<run>/gt-v3/`)
Only the 590 rebuilt binaries were executed (1,784 tool executions incl. the determinism re-runs; 14,169 cached by input sha256 and
tool fingerprint; no tool or adapter changed).  Algorithm level, all claimed categories, answer key v3: cbom-scan P 0.608 / R 0.681;
yara-findcrypt 0.453 / 0.146; signsrch 0.404 / 0.232; the others unchanged.  The two fixed slices moved as the facts predict:
dynamic -O0 programs, cbom-scan precision 0.37 -> 0.88 at equal recall - because the dead helper code is no longer in the files (the
scanner had reported references that really were there), not because a label changed; linked-only programs, recall up for every tool
(cbom-scan 0.49 -> 0.59, signsrch 0.20 -> 0.22, yara-findcrypt 0.16 -> 0.18) now that the references exist.

## D23  Real-world corpus results (2026-10-20, `realworld/scan.json`, `realworld/analysis.md`, `realworld/verify_sample.csv`)
205 of 216 packages hold ELF files (1,904 files); same tool versions as the benchmark run; 0 task errors (signsrch 5 file errors).
Packages with any finding: cbom-scan 155 (95 families), signsrch 92 (43), yara-findcrypt 90 (12), cbomkit-theia 2 (certificate/key
plugins; it does not analyse code).  Agreement is low: mean family-set Jaccard cbom-scan/yara 0.14, cbom-scan/signsrch 0.12,
yara/signsrch 0.37; of 1,832 package-family pairs 1,406 are reported by one tool only.
Blind verification of unconfirmed claims (15 per native tool, random, shuffled, claimant withheld; verifier: a separate model in a fresh
context, no tool outputs, no detection tools): cbom-scan 15/15 true (Wilson 95% CI 80-100%), yara-findcrypt 2/15 (4-38%), signsrch 1/15
(1-30%).  The false claims are look-alike constants or names (Salsa in Go binaries, RIPEMD/MD5 without their constants, Lucifer, HAVAL,
ACSS, Crypton).  Limits: n = 15 per tool; claims confirmed by two or three tools were not verified; recall (what every tool misses) is not
measured; the random sample contained none of cbom-scan's post-quantum claims (ML-KEM in 32 packages, ML-DSA 8, SLH-DSA 7) - these need
a targeted check against D16's "not in the file" rule before they are reported.

## D24  Runtime-provided algorithms are not the program's (2026-11-09, scanner dossier 0024, decision 5)
A Python bundle (PyInstaller, Nuitka) carries its interpreter and native libraries (libpython's HACL* hashes, `_hashlib`, `_ssl`,
libcrypto, cryptography's Rust extension).  The scanner keeps their algorithms in the CBOM but marks them `cbom:usage` =
`runtime-provided`; the program's own algorithms come from its bytecode or constants.  The `cbom-scan` adapter therefore skips
algorithm components with that usage, exactly as `also_present` makes a bundled library's contents neutral: the ground truth scores
what the program uses, not what its runtime can do.  Scoring and labels are otherwise unchanged; other tools are unaffected.

## D25  Answer-key format for everything a scanner reports, layers, and per-input CSVs (2026-11-17)
* `ground_truth/schema.json` gives every field our scanner reports a slot in the expected finding (primitive, params incl. iterations /
  memory / salt / IV / tag sizes, oid, crypto functions, reached, source and binary location, library, certificate / key-material /
  protocol detail) and adds `layers` (L1-L7 of GAPS.md) and `hiding` (T1-T12).  Only facts the generator wrote are filled in, by
  `tools/annotate_answer_key.py` (run by `generators/finalize.py`): layers and hiding from type / tags / build, primitive from the
  vocabulary, importance from usage (called or enabled -> must_find; present or linked-only -> should_find; non-security -> not_scored;
  disabled in config -> must_not_find), source_location parsed from the evidence (9,536 of 28,013 findings).  Fields that would need a
  tool (oid, reached, binary location) stay empty until a generator records them.
* `$defs` in the schema also fix the CSV row formats of the two scanners: `bin_analyzer_row` (our detailed 1.7 CBOM: one row per
  component, call sites, reachability, usage basis, certificate / material / protocol fields; every other `cbom:*` property in
  `other_properties`) and `qdrishti_row` (QDrishti's CBOM as emitted).  `scorer/csv_export.py` writes, per run, two CSVs per input with one
  row per component plus one row per missed expected finding, a `summary.csv` (matcher counts per input and scanner) and a
  `side_by_side.csv` (one row per expected finding, both scanners' status).  Row status uses the matcher's rules (decoys, `also_present`,
  levels); the matcher stays the authority for the numbers.

## D26  Gap filling to the 7 layers, and holdout v2 (2026-11-17/18)
* New generators (GAPS.md section 7) write the input and its answer key from the same snippet table, as D1 requires,
  and **run every program before emitting it** (exceptions, stated in each recipe: Qt apps are compiled only; cross-target
  builds are not run, the x86-64 build of the same source is). Script and managed languages build in pinned Docker images
  on Windows (`generators/script_common.py`); native, Go, Rust, Python and Android in WSL.
* `also_present` lists for bundled libraries and runtimes are expanded to every vocabulary algorithm of the listed
  families (`script_common.present`): a bare family name such as ChaCha or EC-curve does not cover its family.
* Versions blocked by Composer because of security advisories were replaced by the newest patched release
  (phpseclib 3.0.58, php-jwt 7.2.1). liboqs-python 0.16.0.2 carries its own liboqs 0.16.0.
* Groups that span input types (one source built as ELF, Mach-O and PE) are drawn for the holdout as one set
  (`finalize.split`), so they never straddle the split.
* **Holdout v2**: `HOLDOUT_SEED = "holdout-v2"` re-draws the 20 % after this work. It is not strictly blind for JavaScript
  and PHP: the check scans of 2026-11-17 looked at bin-analyzer's results on all JS and PHP inputs.

## D27  Layer 7: answer keys for real Debian packages, from the binaries themselves (2026-11-18)
* Inputs: the 216 packages of the D20 corpus (Debian 13.7, snapshot 20261001T000000Z), unchanged, as input type `realworld`
  (`generators/realworld/gen_realworld.py`).  Until now the corpus had reports only (D23); now every package has an answer key.
* **Method 2, symbols of the shipped files** (`realworld/l7/collect_evidence.py`, WSL): the names each ELF imports and exports
  (dynamic symbol table, present even when stripped); the full symbol table and the compiled source-file names of the Debian debug
  file (`<pkg>-dbgsym` of the same version, from the debian-debug snapshot, matched by GNU build-id, so it is exactly this build;
  198 of 216 packages have one); Go function names from the pclntab, which `strip` keeps (`realworld/l7/gofuncs`); object-file
  symbols of static archives; module / call forms in shipped scripts.  Names are mapped to algorithms by `realworld/l7/rules.py`,
  written from the libraries' public APIs and source naming, not from the scanner's rule files.
* **Method 1, the program's own listing** (`realworld/l7/selfreport.sh`, debian:trixie with apt pinned to the same snapshot; the
  corpus's own .deb files where the suite already had a newer security update; versions recorded next to each output):
  `openssl list`, `ssh -Q`, `sshd -T`, `gpg --version`, `gnutls-cli --list`, `nettle-hash --list`, `hashlib.algorithms_available`,
  `cryptsetup --help`.  It confirms method-2 findings (quoted in their evidence).  An algorithm it lists that no name in the
  package's own files states lives in a linked library: `also_present`.
* **Doc**: a package with nothing method 1 or 2 can read (no ELF, archive or crypto-naming script) takes its Debian description
  as the source and expects no cryptography.
* Expected finding = an algorithm some name in the package states: `called` / must_find when a file imports or calls it,
  `present` / should_find when its code is in the package.  Family-level items are dropped when a specific algorithm of the same
  family is expected.  `also_present`: protocols, formats and random sources (a name does not settle them) and SipHash (hash tables).
* Limits, stated: an algorithm inlined with no function, symbol or source-file name of its own is not in the key, so a scanner that
  finds it is counted wrong; the key is family-level reliable, the algorithm level is reliable only where the name states it.
  Real packages get 3x the per-input timeout (many binaries, each through Ghidra).
* The reference list of every test file and its key source is `ANSWER_KEY_SOURCES.csv` / `.md` (`tools/answer_key_sources.py`,
  run by `finalize.py`).

