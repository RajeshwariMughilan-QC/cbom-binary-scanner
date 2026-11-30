# crypto-bench coverage and build list (2026-11-17)

Goal: before the final two-scanner benchmark (bin-analyzer vs QDrishti binary-scan), every layer and every library a
scanner claims has test files whose **answer key is known because we wrote the code**. Then every finding is either
correct, a miss, or a false positive.

Sources of the "should have" lists:
1. your 7-layer plan (18 algorithms, 13 hiding techniques, 11 languages)
2. the libraries our scanner has rules for (`src/.../params/*_rules*.toml`); a rule with no test app is untested
3. QDrishti's claimed scope (JVM, .NET, Go, native, containers)

## 1. Libraries per language

✅ = test apps exist; ❌ = missing; the number is distinct algorithm families the apps use today.

| Language | Library | Today | Scanner has rules | Action |
|---|---|---|---|---|
| **C** | OpenSSL 1.1.1 / 3.3 / 3.5, LibreSSL | ✅ 44 | ✅ | — |
| C | mbed TLS, wolfSSL, libgcrypt, Nettle, LibTomCrypt, libsodium, Monocypher, Argon2, BLAKE3 | ✅ | partly | — |
| C | liboqs (PQC) | ✅ 6 | ✅ | — |
| C | **NSS** | ❌ | ✅ 78 rules | add apps (build tree `cparams-nss` exists in WSL) |
| C | **s2n-tls** | ❌ | ✅ | add apps (`cparams-s2n` exists) |
| C | **GnuTLS**, **BoringSSL / AWS-LC** | ❌ | ❌ | add (QDrishti/real-world relevance) |
| C | BearSSL | library file only | ❌ | add apps |
| C (Windows) | CAPI, CNG, NCrypt | ✅ 14 / 21 / 5 | ✅ | add Schannel (AcquireCredentialsHandle) app |
| **C++** | **Botan 3** | library file only | ✅ 160 rules | add apps (built in WSL) |
| C++ | **Crypto++** | library file only | ❌ | add apps |
| C++ | **Qt 6** (QCryptographicHash, QSsl*) | ❌ | ✅ 22 rules | add apps (`cparams-qt` exists) |
| **Go** | standard library, x/crypto | ✅ 32 / 17 | ✅ | — |
| Go | **cloudflare/circl**, `crypto/mlkem`, `crypto/mldsa` path | ML-KEM only | ✅ (pqca 161 rules) | add PQC apps |
| **Rust** | RustCrypto hashes/AEAD, ring | ✅ | — | — |
| Rust | **RustCrypto public key** (`rsa`, `p256`, `ed25519-dalek`, `x25519-dalek`), **rustls**, `ml-kem` | ❌ | — | add apps |
| **Java** | JCA, Bouncy Castle | ✅ 26 / 50 | ✅ | — |
| Java | **Tink, Jasypt, Spring Security crypto, Nimbus JOSE, jose4j, Commons Crypto** | ❌ | ✅ 214 rules | add apps (one per library) |
| **Android** | JCA, Bouncy Castle | ✅ 16 / 6 | ✅ | add Tink (Android), Conscrypt |
| **.NET** | System.Security.Cryptography | ✅ 19 | ✅ | — |
| .NET | **BouncyCastle.NET, NSec, Sodium.Core, IdentityModel JWT** | ❌ | ✅ 134 rules | add apps |
| .NET | ML-KEM / ML-DSA (.NET 10) | ❌ | — | add apps |
| **Python** | hashlib/hmac/ssl, cryptography, PyCryptodome | ✅ 9 / 16 / 19 | ✅ | — |
| Python | **PyJWT/jwcrypto/josepy, passlib, paramiko, python-gnupg, liboqs-python** | ❌ | ✅ | add apps |
| **JavaScript / TypeScript** | **node:crypto, WebCrypto, crypto-js, node-forge, jose, jsonwebtoken, bcrypt/bcryptjs, argon2** | ❌ none | ✅ 202 rules | add apps (new generator) |
| **PHP** | **openssl_\*, sodium_\*, hash(), phpseclib, firebase/php-jwt** | ❌ none | ✅ 167 rules | add apps (new generator) |
| **Ruby** | **OpenSSL, Digest, rbnacl, ruby-jwt, bcrypt-ruby** | ❌ none | ✅ 95 rules | add apps (new generator) |

## 2. The plan's 18 algorithms, per language today

`Y` = at least one test app expects it. Every `-` gets a test app (when the library offers the algorithm).

| algorithm | C | C-Win | Go | Rust | Java | Android | .NET | Python | JS | PHP | Ruby |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AES-128-CBC | Y | - | - | - | - | Y | - | Y | - | - | - |
| AES-256-GCM | Y | - | - | Y | Y | Y | Y | Y | - | - | - |
| ChaCha20-Poly1305 | Y | - | Y | Y | Y | - | Y | Y | - | - | - |
| 3DES | Y | Y | Y | - | Y | Y | Y | Y | - | - | - |
| RC4 | Y | Y | Y | - | Y | Y | - | Y | - | - | - |
| RSA-2048 OAEP | Y | - | Y | - | Y | Y | - | - | - | - | - |
| RSA-1024 sign | Y | Y | Y | - | Y | Y | Y | Y | - | - | - |
| ECDSA P-256 | Y | Y | Y | Y | Y | Y | Y | Y | - | - | - |
| Ed25519 | Y | - | Y | Y | Y | - | - | Y | - | - | - |
| X25519 | Y | - | Y | - | Y | - | - | Y | - | - | - |
| DH | Y | Y | - | - | Y | Y | - | - | - | - | - |
| MD5 / SHA-1 / SHA-256 / HMAC-SHA256 / PBKDF2 | Y | Y | Y | Y | Y | Y | Y | Y | - | - | - |
| ML-KEM-768 | Y | - | Y | - | Y | - | - | - | - | - | - |
| ML-DSA-65 | Y | - | - | - | Y | - | - | - | - | - | - |

(CNG's AES rows have no mode in the answer key, so they don't count as AES-128-CBC / AES-256-GCM; Windows has no ChaCha20, Ed25519 or X25519 in CNG.)

## 3. Layers today vs target

| Layer | Inputs today | Covered | Missing (to build) |
|---|---:|---|---|
| L1 Libraries | 4,154 | C, Go, Java, .NET, Python, Rust, Android | JS, PHP, Ruby; C++ apps; the ❌ libraries above; the `-` cells above |
| L2 Hiding | 528 | Java/Android (T2–T6, T8), C (T5, T7, T8, T12), Python (T8, T9) | see section 4 |
| L3 Native builds | 3,809 | C ELF ×4 CPUs, PE x86/x64 (mingw), Go ×(linux, windows, darwin) | C Mach-O, MSVC PE, Windows-ARM64 PE, Rust non-x86-64 |
| L4 Containers | 26 | 1–4 of each of 20 formats | the 3 × 8 grid (JAR, ELF, Python app × zip, tar.gz, deb, rpm, ISO, Docker, nested ×2/×3); Spring Boot JAR; EAR |
| L5 Certs/keys/configs | 297 | ✅ beyond plan | ML-KEM key files, hybrid certs, SSH certificates, JWK |
| L6 Negatives | 1,057 | C/Go 1,019 | Java 24, PE 8, .NET 3, Rust 2, Python 1, **Android 0, JS/PHP/Ruby 0** |
| L7 Real world | 216 Debian packages with answer keys (D27) | Ubuntu .deb packages | Windows/Android/Java/.NET/JS programs; container images |

## 4. Hiding techniques per language today

| | C | Go | Rust | Java | Android | .NET | Python | JS | PHP | Ruby |
|---|---|---|---|---|---|---|---|---|---|---|
| T1 plain | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | - | - | - |
| T2 own wrapper | - | - | - | ✅ | ✅ | - | - | - | - | - |
| T3 name from config/env | - | - | - | ✅ | ✅ | - | - | - | - | - |
| T4 reflection / dlopen / importlib | - | n/a | n/a | ✅ | ✅ | - | - | - | - | - |
| T5 encrypted strings | ✅ consts | - | - | ✅ | ✅ | - | - | - | - | - |
| T6 strip / obfuscator | ✅ strip | ✅ strip | ✅ strip | ✅ ProGuard | ✅ R8 | - | - | - | - | - |
| T7 hand-written | ✅ | - | - | - | n/a | - | - | - | n/a | n/a |
| T8 packed / frozen | ✅ UPX | - | - | ✅ fat JAR | - | ✅ single-file | ✅ PyInstaller, Nuitka | - | - | - |
| T9 compiled only | n/a | n/a | n/a | (class only ✅) | ✅ DEX | ✅ | ✅ .pyc | - | n/a | n/a |
| T10 other language's code | - | - | - | - | ✅ JNI | - | - | - | n/a | n/a |
| T11 static link | ✅ | ✅ | ✅ | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| T12 stacked | ✅ | - | - | ✅ | ✅ | - | - | - | - | - |

## 5. Build list, in order

Each step adds a generator (or extends one) that writes the input **and** its answer key from the same template, adds
2–4 per-language negatives, and is checked with `make verify` and the test suite before the next step.

| # | Step | New inputs (≈) | Tools needed | On this machine |
|---|---|---:|---|---|
| 1 | **JavaScript/TypeScript**: 8 libraries × source + `pkg`/Node-SEA/asar packaged; T2–T6, T8 | 90 | Node 20+, npm packages | Node on Windows ✅; npm packages to download |
| 2 | **PHP**: openssl, sodium, hash, phpseclib, php-jwt; phar; T2–T6 | 40 | php-cli, composer | ❌ install in WSL (`apt install php-cli composer`) |
| 3 | **Ruby**: OpenSSL, Digest, rbnacl, ruby-jwt, bcrypt; gem; T2–T6 | 35 | ruby, gem | ❌ install in WSL (`apt install ruby-full`) |
| 4 | **Java libraries**: Tink, Jasypt, Spring Security crypto, Nimbus, jose4j, Commons Crypto (+ Android Tink) | 40 | JDK, Maven jars | ✅ JDK; jars to download |
| 5 | **.NET libraries**: BouncyCastle.NET, NSec, Sodium.Core, IdentityModel; .NET 10 ML-KEM/ML-DSA; T2–T5, T6 Obfuscar, T10 P/Invoke | 45 | .NET SDK 8/10, NuGet | ✅ .NET SDK; NuGet packages to download |
| 6 | **C/C++ libraries**: NSS, s2n, GnuTLS, AWS-LC, BearSSL apps; Botan, Crypto++, Qt apps; Schannel | 120 | WSL gcc/g++ (✅), library builds (mostly ✅ in `/root/blibs`) | mostly ✅ |
| 7 | **Python libraries**: PyJWT, jwcrypto, passlib, paramiko, gnupg, liboqs-python; T2–T5, T10 C extension | 35 | pip packages | ✅ |
| 8 | **Go/Rust**: circl + Go PQC; RustCrypto public-key, rustls, ml-kem; T2, T3, T5, T7, T8 UPX; garble | 60 | Go ✅, cargo ✅, garble (go install) | ✅ mostly |
| 9 | **The missing `-` algorithms** in section 2 for every language (fold into steps 1–8) | — | — | — |
| 10 | **L3**: C Mach-O x64/arm64 via `zig cc`; MSVC PE; ARM64 PE (llvm-mingw); Rust aarch64/armv7/windows/macOS | 60 | zig, llvm-mingw, VS Build Tools or clang-cl+xwin | ❌ downloads |
| 11 | **L4 grid**: 3 bases × 8 packagings + Spring Boot JAR + JAR→WAR→EAR→tar→Docker | 30 | WSL tools ✅ (genisoimage for ISO) | mostly ✅ |
| 12 | **L5 extras**: ML-KEM keys, hybrid certs, SSH certs, JWK | 15 | OpenSSL 3.5 ✅ | ✅ |
| 13 | **L6 negatives per language** (no crypto; names in comments only; crypto never called; look-alikes) | 60 | as above | — |
| 14 | **Fresh holdout** (re-draw the 20% blind split), `make verify`, then the final benchmark | — | — | — |

Total ≈ 630 new inputs. Library versions are pinned and every downloaded package's licence is recorded in its
manifest entry, as for the existing generators.

## 6. Fairness checks for the final run

- Report each layer and language separately; QDrishti does not claim certificates, keys, keystores, configs, Python, Android, JS, PHP or Ruby, so those are "not in scope" for it, never "missed".
- Run bin-analyzer twice (Ghidra on, the image default, and `BENCH_GHIDRA=0`).
- QDrishti's parameter properties (`key_size`, `cbom:crypto:hashFunction`, mode, padding, curve) are read (done).
- Check `unmapped_names` in `summary.csv` after each run so neither scanner loses credit for a spelling.

## 7. Progress

| # | Step | Status | Inputs | Notes |
|---|---|---|---:|---|
| 1 | JavaScript / TypeScript | ✅ 2026-11-17 | 110 | `generators/js/gen_js.py`; node 24.11.1 (ML-KEM/ML-DSA), 8 npm libraries; T1–T6, T8 (bundle, asar, Node SEA, bun, deno), T9, T12; every program run before emission |
| 2 | PHP | ✅ 2026-11-17 | 46 | `generators/php/gen_php.py`; openssl/hash/sodium/password, phpseclib 3.0.58, php-jwt 7.2.1 (older pins blocked by Composer security advisories); no ML-KEM API in PHP 8.3 |
| 3 | Ruby | ✅ 2026-11-17 | 39 | `generators/ruby/gen_ruby.py` + `Dockerfile` (libsodium, rbnacl 7.1.2, jwt 3.3.0, bcrypt 3.1.22); ML-KEM/ML-DSA via OpenSSL 3.5; RC4 disabled in that OpenSSL |
| 4 | Java libraries | ✅ 2026-11-17 | 47 | `generators/jvm/gen_jvm_libs.py`; Tink, Jasypt, Spring Security crypto, Nimbus, jose4j, Commons Crypto (Maven in Docker) |
| 5 | .NET libraries | ✅ 2026-11-18 | 35 | `generators/dotnet/gen_dotnet_libs.py`; BouncyCastle.NET 2.4.0, NSec, Sodium.Core, IdentityModel JWT, .NET 10 MLKem/MLDsa; hiding T1–T6, T8, T10 (P/Invoke into libcrypto), T12 |
| 6 | C / C++ libraries | ✅ 2026-11-18 | 61 | `generators/native/gen_native_libs.py`; NSS, s2n, BearSSL, GnuTLS, Botan 3 (ML-KEM/ML-DSA), Crypto++, Qt 6 (compiled, not run), Schannel, CNG; AWS-LC / BoringSSL not done (no scanner rules yet) |
| 7 | Python libraries | ✅ 2026-11-18 | 24 | `generators/python/gen_python_libs.py`; PyJWT, jwcrypto, passlib, paramiko, python-gnupg, pycryptodomex, liboqs-python; hiding T1–T6, T8 zipapp, T10 C extension, T12 |
| 8 | Go / Rust | ✅ 2026-11-18 | 24 + 39 | `generators/go/gen_go_libs.py` (crypto/mlkem, circl ML-KEM/ML-DSA/Ed448/X448; garble, UPX, hand-written SHA-256/ChaCha20); `generators/rust/gen_rust_libs.py` (rustup 1.86; RSA, P-256, Ed25519, X25519, 3DES, RC4, ML-KEM; hand-written SHA-256, UPX) |
| 9 | the `-` algorithm cells | ✅ 2026-11-18 | (in 5–8) | CNG AES-CBC/GCM, RSA-OAEP, X25519; Android ChaCha20-Poly1305, Ed25519, X25519, ML-KEM, ML-DSA; Rust AES-128-CBC; Python DH. Not offered by the platform (n/a): DH in Go/Rust/.NET, RC4 in .NET/Ruby, ML-KEM/ML-DSA in PHP 8.3 and CNG (mingw), ChaCha20/Ed25519 in CNG |
| 10 | L3 build matrix | ✅ 2026-11-18 (MSVC open) | 56 + 15 | `generators/native/gen_crossbuild.py` (zig 0.13.0: x86_64/aarch64 macOS Mach-O, aarch64 Windows PE, riscv64 Linux); Rust cross targets via cargo-zigbuild. **MSVC-built PE: not done (needs Visual Studio Build Tools)** |
| 11 | L4 grid | ✅ 2026-11-18 | 28 | `generators/archives/gen_archives_grid.py`: JAR / ELF / Python × zip, tar.gz, deb, rpm, ISO, docker-save, nested ×2, ×3; Spring Boot JAR; JAR→WAR→EAR→tar.gz→docker |
| 12 | L5 extras | ✅ 2026-11-18 | 14 | `generators/certs/gen_keys_extra.py`: ML-KEM/ML-DSA/SLH-DSA key files, hybrid X25519MLKEM768 TLS configs, OpenSSH certificates, JWK/JWKS |
| 13 | L6 per language | ✅ 2026-11-18 | 3–4 per language | JS, PHP, Ruby, .NET, Python, Go, Rust (strings only, look-alikes, hello world); Android: code without crypto (only the APK signature is expected) |
| 14 | fresh holdout | ✅ 2026-11-18 | 1,339 (20.3 %) | `finalize.py` seed `holdout-v2`; groups spanning input types are drawn as one set. **Not strictly blind for JS and PHP**: their check scans this week looked at results on both splits |

Totals 2026-11-18: **6,596 inputs, 29,326 expected findings**; layers L1 4,536 · L2 620 · L3 3,986 · L4 54 · L5 311 · L6 1,078.

| 15 | L7 real-world answer keys | ✅ 2026-11-18 | 216 | `generators/realworld/gen_realworld.py` (DECISIONS D27): the D20 Debian corpus with keys from method 2 (dynamic symbols, Debian debug symbols matched by build-id, Go pclntab, script code; `realworld/l7/collect_evidence.py`, `rules.py`), method 1 (the programs' own listings at the same versions; `realworld/l7/selfreport.sh`), doc where neither applies |
| 16 | answer-key reference | ✅ 2026-11-18 | all | `ANSWER_KEY_SOURCES.csv` (every file: path, key file, how the key was made, how it was checked) and `ANSWER_KEY_SOURCES.md` (per generator) |
| 17 | benchmark runner | ✅ 2026-11-18 | | 3 bin-analyzer containers (`--containers`), Ghidra on by default (`--ghidra on`), one-line progress bar, `--layers`, retry of stored errors |

Still open (small): MSVC builds; T7 hand-written crypto in Java / .NET / Python / JS; T9 Kotlin; T10 Node native addon; AWS-LC / BoringSSL apps.

Findings from the first check scans (bin-analyzer, Ghidra off), for the scanner's to-do list, not the answer key:
- JS: algorithm precision 1.00, recall 0.60; Node 24 `ml-kem-768` / `encapsulate` not recognised (11 misses).
- PHP: precision 0.80, recall 0.60; `RS256` read as RSA key size 256; OAEP padding of one RSA key copied onto another key in the same file.
- 100 MB executables (Node SEA, bun, deno) time out after 40 min even without Ghidra, and the container keeps scanning after the client gives up.
- Benchmark harness: one container processes requests effectively one at a time, so per-file times include queueing. Run 2–3 containers for the final benchmark.
