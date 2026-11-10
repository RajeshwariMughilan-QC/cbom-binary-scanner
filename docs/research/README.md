# Research dossiers

A **research dossier** is the gate a module passes before its plan is finalised and before
any implementation starts. It exists because the failure mode this project is most exposed
to is not bad code — it is building a defensible-looking tier on an invented threshold, an
unverified licence, or a technique the literature already measured and found wanting.

A dossier is not a spike. `docs/spikes/` answers *"does this work on our machine"* by
running something. A dossier answers *"has someone already done this, what did they
measure, and what did they say went wrong"* by reading the field. A module usually needs
both, dossier first — the dossier decides what the spike should try.

## What a dossier must contain

1. **Prior art, named and dated.** Papers, tools, and their venues. Not "it is known
   that"; a citation with a URL.
2. **Their numbers, not ours.** Published thresholds, accuracy, runtime, corpus size.
   Where a number is going to end up in our code as a constant, the dossier says where it
   came from and under what measurement conditions it was obtained.
3. **Their stated failure modes.** Verbatim where it matters. Authors are usually the
   harshest and most specific critics of their own technique, and of the technique we were
   about to copy.
4. **Licence verification against the actual `LICENSE` file**, not against general
   knowledge or a search summary. Commercial-use compatibility stated explicitly.
5. **What we adopt, what we reject, and why.** Including the case where the honest answer
   is that the module should not be built.
6. **Amendments to the plan.** The dossier is allowed — expected — to contradict the plan
   that prompted it.

## Numbering

Sequential, never renumbered. A dossier may be superseded by a later one, which links back.

- [0001 — Native-tier crypto identification](0001-native-tier-crypto-identification.md) —
  prior art for N1/N4/N5/N6. Establishes the 55%-bitwise threshold's real provenance (and
  why it does not transfer to our static design), kills `cwe_checker`/BinCrypto as
  integration targets on licence grounds, confirms the family-only restriction against
  published evidence, and surfaces NTT-constant fingerprinting for PQC as a cheaper,
  higher-yield alternative to the whole deep stack.
- [0002 — Go `pclntab` symbol recovery](0002-go-pclntab-symbol-recovery.md) — verdict:
  build it. Measured 14 of 21 crypto packages in a real `docker.exe` naming algorithms the
  scanner reports nothing for today, including ECDSA/ECDH/Ed25519 and shipped DES/RC4/MD5.
  Records the header-layout trap that passes on one binary and fails on the next.
- [0003 — Go `buildinfo` and GODEBUG](0003-go-buildinfo-and-godebug.md) — verdict: build
  it. Exact versions for all 83 of `kubectl.exe`'s dependencies, and ten non-default crypto
  settings in `docker.exe` including post-quantum key exchange switched off. Records why
  polarity must be per-setting rather than per-digit, and the schema gap that leaves an
  absence claim with nowhere to go.
- [0004 — Validating the symbol-attribution rules](0004-attribution-rule-validation.md) —
  the Phase C gate, run as far as the corpus allows. Leave-one-library-out generalisation
  is 91.8–100%, better than feared; four real defects found, the worst being ML-DSA
  reported as classical DSA. The literal held-out gate is blocked on four unbuilt corpus
  libraries.
- [0005 — Generalizable symbol attribution, and growing the corpus](0005-generalizable-symbol-attribution.md)
  — W1's harvest reaches 96.8% on libraries the corpus holds but 55.3% on one held out.
  Adopts scan-time rules over structured symbol tables only, with a vocabulary compiled from
  CycloneDX, OpenSSL, BouncyCastle, Conscrypt and liboqs; adds Nettle, libgcrypt, Crypto++,
  LibreSSL and AWS-LC, several versions each, and Debian `symbols` files as version data.
- [0006 — Identifying algorithms from constants carried in instructions](0006-instruction-constant-identification.md)
  — the N3c tier: compilers emit hash IVs and round constants as instruction operands, one
  word per instruction, so contiguous-table matching misses them. Capstone-based operand
  matching scoped per function, width-exact, distinguishing words only.
- [0007 — Constant tables for the remaining primitives](0007-primitive-constant-tables.md) —
  RC2, SEED, ARIA, Camellia, Whirlpool, SM3, GOST, Streebog/Kuznyechik and BLAKE2 tables parsed
  from vendored RFC text rather than typed, required to occur in a real build, and gated by
  known-answer tests; stripped OpenSSL recall 21/27 -> 27/27. Records what was not done
  (Salsa20, IDEA, RIPEMD-160 immediates).
- [0008 — Key size, curve and mode in managed code](0008-managed-crypto-parameters.md) — the
  key size is in a different call from the algorithm name (`initialize(1024)` against
  `getInstance("RSA")`). Object-tracking simulators for JVM, DEX and CIL, forward-branch
  stack merging, `invokedynamic` string recipes, and the correlator/CBOM change that makes
  RSA-1024 and RSA-4096 different components.
- [0009 — Server configuration surfaces: nginx, httpd, HAProxy, OpenSSH](0009-server-config-surfaces.md)
  — real parsers with each format's own semantics (exclusions are not enablements, `no-sslv3`
  enables nothing, `tune.ssl.default-dh-param` is a maximum), includes confined to the scan
  root, OpenSSL names filled from OpenSSL's own headers, and every weakness flag carrying its
  source (RFC 8996/7568/6176/9142, ssh-audit, IANA, Mozilla guidelines 6.0).
- [0010 — A frozen benchmark, and the precision work it exposes](0010-benchmark-and-precision.md)
  — 51 inputs rebuilt by script, two provenance-labelled ground truths (the blind native
  reference; a source-derived managed/config one), junk and false-attribution defined so
  they cannot be gamed by hand, and the W7 defects the first frozen run exposed.
- [0012 — Finite-field DH groups and Twofish tables](0012-dh-groups-and-twofish-constants.md) —
  W5 second slice: 13 MODP/FFDHE primes parsed from RFC 2409/3526/7919 and checked against the
  RFCs' closed forms and OpenSSL; Twofish q0/q1 derived from the paper's t-tables and equal to
  Go's and Bouncy Castle's, with a full-cipher KAT.
- [0013 — Windows CNG algorithm-id literals and CAPI imports](0013-windows-cng-capi-literals.md)
  — W6: UTF-16 `BCRYPT_*_ALGORITHM` literals from the generated windows-rs table, reported only
  as whole wide strings beside a CNG entry point; CAPI as an API-family marker. certutil.exe
  0 -> 14 algorithms. CALG_* ids not done: no vendored source.
- [0014 — OpenSSH key files and Match/Host scope](0014-openssh-keys-and-config-scope.md) —
  public keys (.pub, authorized_keys, known_hosts) by self-verifying blobs, openssh-key-v1
  private keys with cipher/KDF/rounds from the plaintext header, PEM DSA and key algorithms;
  sshd/ssh_config weaknesses carry their Match/Host scope. Literals checked against OpenSSH's
  vendored PROTOCOL.key and sshkey.c.
- [0015 — gccgo binaries and optimisation levels](0015-gccgo-and-optimisation-levels.md) —
  one program built 19 ways (gc -N -l/default/-s -w; gccgo -O0..-Os, LTO, stripped, libgo.so).
  gccgo names decoded per GCC names.cc and read through the Go package map, packages from
  `.go_export` and `..import`; GODEBUG settings only where the governed code is linked;
  modes only where Go binds them to a cipher; FIPS DES S-boxes gated on 470 NIST vectors.
  gccgo 5/15 -> 15/15, libgo.so 0/15 -> 13/15, three false positives removed.
- [0016 — One binary-image model, LIEF primary, own reader as fallback](0016-binary-image-model-and-lief.md) —
  six ELF and four PE readers folded into one model (`native/binary_image.py`); LIEF 1.0.0
  (Apache-2.0) reads first, the own reader where LIEF fails or contradicts the header. The
  own reader gained PT_DYNAMIC, SHN_XINDEX, SHF_COMPRESSED, REL implicit addends, PE
  delay-load imports and forwarded exports; the two agree field for field on 1,444 images.
- [0017 — .NET single-file bundles and independent cross-checks](0017-bundles-and-independent-cross-checks.md) —
  bundles read per dotnet/runtime's writer and host (manifest 1.0/2.0/6.0, DEFLATE); the
  apphost stands in for the whole file. dnfile agrees with the metadata reader on 815,971 rows
  of 402 assemblies; GoReSym on every function, version and module of 35 Go binaries (ours adds
  inlined names). Fixed: UTF-8 Go names, pre-1.18 pointer buildinfo, x86 PC-relative xrefs
  (733 of 13,515 were right; now agrees with objdump on 105,005 pairs).
- [0018 — Call-graph reachability: Capstone against Ghidra](0018-call-graph-reachability-capstone-vs-ghidra.md) —
  ten Go binaries (stripped, PE, arm64, Go 1.22/1.24), scored against coverage-build execution.
  The two engines agree on 1,162 of 1,168 package decisions; Capstone over `pclntab` takes
  6–13 s, Ghidra 42–584 s. Sound needs `init` roots and itab/funcval edges (code edges alone:
  15 real misses); two FIPS-mode rules lift correctly-labelled linked-only packages from 24 to
  51 of 99 with none missed. Stored closures (`sync.Pool.New`) and inlined callees are next.
- [0019 — Go call-site parameters](0019-go-call-site-parameters.md) — PQCA's Go rules
  (Apache-2.0, 98) validated against Go's API listing, 22 gaps closed (TLS groups, signature
  hashes, crypto.Signer, stdlib SHA-3); Ghidra 12.2 facts script + rules, scored on 32 Go
  binaries (1.24/1.25, amd64/arm64/Windows/stripped): 87% exact, 3% candidates, 0 wrong, 10%
  missed; run-time values never invented. Optional `--ghidra` in the scanner.
- [0020 — C call-site parameters, OpenSSL](0020-c-openssl-call-site-parameters.md) — OpenSSL
  1.1.1w / 3.5.0 headers and the QuantShield KB (pinned) generate C rules; macros become rules on
  the ctrl function they expand to, with `when` conditions; same Ghidra engine as 0019. 89/95
  KB decision points have a rule (6 explained); 60-binary corpus (1.1.1w/3.5.0, -O0/-O2,
  stripped, aarch64): 364/364 exact, 0 wrong; 17 real programs: 49% of read arguments valued.
- [0021 — Windows call-site parameters](0021-windows-cng-capi-schannel-call-site-parameters.md) — CNG,
  CryptoAPI, Schannel from mingw-w64's public-domain headers (+ windows-rs strings): IAT calls,
  wide strings, structs passed by pointer (SCHANNEL_CRED 32/64-bit layouts), rules split by pointer
  size after a 64-bit parameter. 23 KB decision points: 17 read, 6 explained, 0 missing; 20 PE
  files: 126/128 exact, 0 wrong; 17 System32 programs: 61% of read arguments valued.
- [0022 — C call-site parameters, mbedTLS and PSA](0022-c-mbedtls-psa-call-site-parameters.md) —
  done. 674 rules generated from the headers of 12 release lines (2.16 ... 4.2 + TF-PSA-Crypto);
  the binary's sonames pick the release family, since enum values change between lines. API
  coverage mbedtls 56/64 (0 missing), PSA 15/15; corpus 165 binaries: 1440 / 1443 exact, 0 wrong,
  0 spurious (92.7% and still 0 wrong without the family). Three engine additions: constant
  lists (`data`), constant-pool loads and folded vector stores into stack structs.
- [0023 — Managed call-site parameters](0023-managed-call-site-parameters-jvm-android-dotnet.md) — JVM,
  Android, .NET from existing knowledge bases (sonar-cryptography Java rules, CrySL, CodeQL JCA, the
  QuantShield KB): bytecode facts through the shared rules engine, same call_sites as Go and C. JCA +
  Android: 0 unexplained gaps; bench 98 sites: padding 22/22, hash 11/11, mode 10/10, 0 wrong.
- [0024 — Python: scripts, bytecode, PyInstaller, Nuitka](0024-python-scripts-bytecode-pyinstaller-nuitka.md)
  — plan approved 2026-11-09, in progress. Own bounds-checked marshal reader and per-version opcode
  tables generated from CPython (PSF-2.0; every GPL bytecode tool rejected), `.py` / `.pyc`
  (3.0-3.15) / PyInstaller / Nuitka facts through the shared rules engine; rules from the KB's
  Python folder and sonar-cryptography's Python rules. Reader vs each interpreter's own `dis`
  over its stdlib: 0 disagreements. Integration notes: `0024-integration-notes.md`.
- [0025 — C call-site parameters, liboqs](0025-c-liboqs-call-site-parameters.md) — plan approved
  2026-11-09: string-keyed post-quantum KEM / signature names (`OQS_KEM_new("ML-KEM-768")`),
  per-algorithm exports and the oqs-provider route, with release families for meaning.
- [0026 — C call-site parameters, libsodium and libargon2](0026-c-libsodium-libargon2-call-site-parameters.md)
  — plan approved 2026-11-09: algorithm from the import name, password-hash costs
  (`opslimit` / `memlimit`, Argon2 `t_cost` / `m_cost` / parallelism) read at the call.
- [0027 — Call-site reachability, every language](0027-call-site-reachability-all-languages.md)
  — 2026-11-10: each call site gets `reached` yes / no / unknown from one model -- Ghidra's call
  graph for compiled code (roots from the headers), class-level RTA over constant pools / tokens
  for JVM / Android / .NET, the bytecode walker for Python. Against execution: 0 executed call
  sites marked unreached in any language; reflection / dlsym / getattr give `unknown`.
