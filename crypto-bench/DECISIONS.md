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
