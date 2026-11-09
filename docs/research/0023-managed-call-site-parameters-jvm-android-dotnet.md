# 0023 — Managed call-site parameters: JVM, Android (Dalvik), .NET

**Written:** 2026-11-05. **Status:** survey, measurement and plan; **no code yet** (awaiting go).
**For:** workstream W4 of `docs/plans/call-site-parameters-other-languages.md`: make bytecode
call-site parameters as complete as Go (0019) and C (0020, 0021), reusing existing knowledge
bases instead of extending hand-written tables, and emit them in the same `call_sites` /
`parameter_summary` shape. Inventory facts only.

## What exists today (read, not changed)

- `managed/jca_parameters.py`: one hand-written table shared by the JVM walker
  (`resolver.py`, `flow.py` stack simulation) and the Dalvik walker (`dex_parameters.py`,
  forward dataflow over androguard blocks): 17 factory `getInstance`s, 6 parameter specs, 2
  constructed findings, `initialize`/`init` sizes, key consumers (key provenance), the Android
  `KeyGenParameterSpec.Builder`.
- `managed/dotnet_parameters.py` + `dotnet_resolver.py`: BCL `T.Create(...)`, `new T(...)`,
  `KeySize`/`Mode`/`Padding` setters, `ECCurve.NamedCurves.*`, .NET 10 ML-KEM/ML-DSA/SLH-DSA,
  `Rfc2898DeriveBytes.Pbkdf2` (hash only).
- Output: parameters ride on **evidence records** (`CryptoParameters`: key_size, curve, mode,
  padding, hash, oid). They never reach `ScanResult.parameters`, so bytecode has no
  `call_sites`, `parameter_summary` or `describes` -- unlike Go and C.
- Structural limit: `SiteParameters` has no iteration count, salt / output length, TLS
  versions or cipher suites, so `PBEKeySpec(pw, salt, 600000, 256)`,
  `Rfc2898DeriveBytes(..., 100000, HashAlgorithmName.SHA256)`, `SSLContext.getInstance("TLSv1.3")`
  and `SSLParameters.setProtocols(...)` cannot be expressed at all.

## Existing knowledge bases: survey and licences (read from the sources)

| Source (pinned) | What it is | Covers | Licence |
|---|---|---|---|
| **cbomkit/sonar-cryptography** (ex PQCA), commit `bee9964` | Detection-rule DSL per API (`forObjectTypes(..).forMethods(..).withMethodParameter(..).shouldBeDetectedAs(new KeySizeFactory(..))`), the same DSL the Go rules (0019) were generated from | Java only: `jca` 43 rule classes (81 rules, 38 APIs), `bc` 88 classes (199 rules, 104 BouncyCastle lightweight APIs incl. ML-KEM / ML-DSA), `ssl` 6, `random` 1. 275 argument readers: algorithm, key size, MAC / block / salt / IV size, protocol, padding, mode | **Apache-2.0** (repo `license`; vendored for Go already) |
| **CrySL rules** (CROSSINGTUD/Crypto-API-Rules), commit `d444062` | Usage specifications: OBJECTS, EVENTS (each API), ORDER, CONSTRAINTS (allowed values: `keySize in {2048, 3072, 4096}`) | JCA 51 specs (120 APIs, 89 value-set constraints), BouncyCastle-JCA 50, BouncyCastle 36, **Tink 23** | **EPL-2.0**: no root licence; each rule set's `LICENSE` and `pom.xml` say EPL-2.0. Not on this repo's permitted list (decision 1) |
| **CodeQL** `java/ql/lib/experimental/quantum/JCA.qll`, commit `07502a6` | QL model of JCA crypto (algorithm instances, value consumers, operations) for CBOM inventory | 16 JCA classes, 43 (class, method) pairs | **MIT** |
| **QuantShield KB** (user's, commit `cd86e31`) `Java/`, `CSharp/` | Per-library API rows with role, category, parameter types, algorithm hints | Java: 14 libraries, 19,219 decision rows (5,308 calls; the rest static constants). C#: .NET BCL 103, BouncyCastle.NET 12, NSec 4, libsodium-net 8, JWT 4 | internal; rows inherit each library's licence (below) |

Licences of the libraries whose APIs the rows describe (GitHub `license`, 2026-11-05):
BouncyCastle Java / .NET **MIT**, Tink **Apache-2.0**, Conscrypt **Apache-2.0**, nimbus-jose-jwt,
jose4j, jasypt, spring-security-crypto, Apache xmlsec, commons-crypto **Apache-2.0** (project
pages), dotnet/runtime **MIT**, NSec **MIT**, Microsoft IdentityModel **MIT**, **OpenJDK
GPL-2.0 with Classpath Exception** (the `jdk_crypto_core`, `jdk_internal`, `javax_xml_crypto`
rows; decision 2), libsodium-net: not confirmed (no licence returned).

## Measurement 1: API coverage of the current tables (seconds, no binaries)

"Handled" = the walker reads an algorithm or parameter from the call, or links objects through
it. Script kept with the plan; numbers 2026-11-05.

| Source | Library / rule set | APIs | handled now |
|---|---|--:|--:|
| QuantShield KB (call decision points) | JDK crypto core | 177 | 35 (20%) |
| | Android keystore | 15 | 3 (20%) |
| | BouncyCastle (+ SpongyCastle) | 2,237 (+1,156) | 0 |
| | Tink | 404 | 0 |
| | Conscrypt, nimbus-jose-jwt, jose4j, jasypt, spring-security-crypto, xmlsec, commons-crypto | 48 / 145 / 220 / 268 / 40 / 312 / 16 | 0 |
| | .NET BCL | 98 | 60 (61%; +14 more are `AesCng.Create()`-style calls that compile to the handled base `Create`) |
| | BouncyCastle.NET, NSec, libsodium-net, JWT | 6 / 2 / 4 / 2 | 0 |
| sonar-cryptography | jca (that read a value) | 34 | 16 (47%) |
| | bc | 75 | 0 |
| | ssl | 4 | 1 |
| CrySL | JCA | 120 | 39 (32%) |
| | BouncyCastle-JCA / BouncyCastle / Tink | 118 / 86 / 34 | 39 / 3 / 0 |
| CodeQL JCA model | (class, method) pairs | 43 | 23 (53%); not ours: `IvParameterSpec`, `GCMParameterSpec`, `RSAGenParameterSpec`, `DSAParameterSpec` |

## Measurement 2: accuracy on the bench's managed samples (current scanner, static path)

`crypto-bench/studies/params/out/samples.json`: 59 programs (20 JVM, 20 Android, 19 .NET), 121
expected call sites with algorithm and parameters. Matched against the scanner's evidence:

| | algorithm | key size | mode | padding | hash | curve |
|---|--:|--:|--:|--:|--:|--:|
| JVM | 57/60 | 12/12 | -- | 0/8 (8 present, raw spelling) | **0/5** | -- |
| Android | 33/38 | 4/4 | 8/10 | 2/14 (+8 raw spelling) | **0/6** | -- |
| .NET | 18/23 | 12/12 | -- | **0/8** | -- | 0/2 (2 present as `nistP256`) |

What the misses are:
- **hash never split out of a name**: `Mac/KeyGenerator.getInstance("HmacSHA256")`,
  `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")`, `Signature.getInstance("SHA256withRSA")`.
- **spelling, not absence**: padding reported as the JCA token (`PKCS5Padding`,
  `OAEPWithSHA-256AndMGF1Padding`), curve as .NET's `nistP256` -- not the canonical
  PKCS7 / OAEP / P-256 the rest of the scanner uses.
- **.NET padding** is an argument of a later call (`rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256)`,
  `SignData(..., RSASignaturePadding.Pss)`): not modelled.
- algorithm: `RandomNumberGenerator.GetBytes` (static, 4), reflective
  `getMethod("getInstance").invoke(null, "MD5")` (Android, 3), `CryptoConfig.CreateFromName` (1),
  naming (`PBEWithMD5AndDES` vs PBKDF1, `DESede` vs 3DES).

## Plan (for approval)

1. **Vendor, pinned** (`scripts/vendor_fetch.py`): sonar-cryptography's Java rule sources
   (Apache-2.0, `bee9964`); CodeQL `JCA.qll` (MIT, cross-check only); the KB's Java and C# rows
   **for the permissively licensed libraries only**, filtered to call decision points (the
   full Java spec is 6.5 MB); CrySL and the JDK rows per decisions 1 and 2.
2. **Generate, `--check`**: `scripts/generate_jvm_param_rules.py` turns sonar's Java DSL into
   rules in the shared schema (`params/jvm_rules_pqca.toml`, + hand-written `jvm_rules.toml`
   with `extends`/`replaces`), as 0019 did for Go: owner, method, argument positions and what
   each reads. .NET has no sonar rules: `scripts/generate_dotnet_param_rules.py` from the KB
   rows, validated against dotnet/runtime's reference assembly sources (MIT), as Go rules are
   validated against Go's API listing.
3. **Engine: extend, not rebuild.** The JVM and Dalvik walkers and the CIL simulator already
   compute each argument's values (strings, ints, array lengths, the creating site of an
   object). They additionally emit one fact per crypto call, in the shape `params/apply.py`
   reads (`{"callee", "caller", "address": bytecode offset, "args": [...]}`), plus the
   receiver's creating site, so `getInstance("RSA")` ... `initialize(2048)` stays one key.
   The rules turn facts into `ParamFinding`s; a `ParameterReport` per class unit (language
   `jvm` -- shared by JVM and Dalvik -- or `dotnet`, engine `bytecode`) goes into
   `ScanResult.parameters`, so `cbom/parameters.py` emits the same `call_sites`,
   `parameter_summary`, `describes` and promoted fields as Go and C. The existing evidence
   records and identification stay as they are.
   Additive changes to shared files only: schema decoders (JCA transformation and names,
   .NET enum members, name-to-hash), a receiver-link source in `apply.py`.
4. **Close the measured gaps first**: hash from names (Hmac*, PBKDF2WithHmac*, *withRSA/ECDSA),
   canonical padding / curve names, iterations + salt + output length (`PBEKeySpec`,
   `Rfc2898DeriveBytes`, `HKDF`), TLS versions and suites (`SSLContext.getInstance`,
   `SSLParameters.setProtocols/setCipherSuites`, `SslStream` `SslProtocols`), .NET
   `RSAEncryptionPadding` / `RSASignaturePadding`, BouncyCastle lightweight API (sonar's 75
   argument readers: `RSAKeyGenerationParameters`, `KeyParameter` length, `AEADParameters`
   MAC size, ML-KEM / ML-DSA parameter sets), Tink key templates, BouncyCastle.NET
   `*Utilities.Get*("AES/GCM/NoPadding")`.
5. **Measure** (numbers in this dossier, before and after): (1) API coverage per library
   against KB + sonar + CodeQL, a script and a test that fails if it drops; (2) the 121
   bench call sites above, scored on the new `call_sites`, 0 wrong values required; (3) real
   apps (`crypto-bench/realworld` and a few APKs / NuGet-using assemblies), unclassified
   calls and unread arguments ranked, as in 0020 / 0021.

Scope guard (from the brief): no edits to `params/c_*` or W3 files; shared files extended
additively; line endings preserved; only touched files linted; no commits.

## Decisions (2026-11-05, the user)

1. **CrySL: used, alongside the KB, without duplication.** Vendored unmodified with each rule
   set's `LICENSE` (EPL-2.0), read only by the generator (API names, argument positions,
   CONSTRAINTS value sets); never compiled in or shipped. "EPL-2.0" joins the permitted list
   with that note -- the same terms MPL-2.0 sources have here. Each generated rule names its
   source; an API two sources describe becomes one rule (one source's positions, the other's
   value sets).
2. **JDK rows: kept where they add something.** Measured against sonar + CrySL + CodeQL:
   `jdk_internal` (239 `sun.security.*` calls, none elsewhere) is provider-internal code
   applications do not call -- **dropped**. `jdk_crypto_core` (177 calls, 115 found nowhere
   else: `CertPathBuilder/Validator/CertStore.getInstance("PKIX")`, `SignedObject`,
   `DrbgParameters`, `KeyStore` entries, `DigestInputStream.setMessageDigest`,
   `Security.addProvider`) and `javax_xml_crypto` (31 calls, 30 elsewhere-absent: XML
   signature algorithm URIs) -- **kept** as API facts (OpenJDK: GPL-2.0 with the Classpath
   Exception; names and signatures only, no code).
3. **Order**: JCA + Android first (the measured gaps and the `call_sites` output), then .NET,
   BouncyCastle lightweight, Tink, the remaining Java libraries.

## Results, phase 1: JCA + JSSE + Android (2026-11-07)

**Built.** Vendored and pinned: `sonar-cryptography-java-rules` (Apache-2.0, `bee9964`, the rule
sources as one derived file), `crysl-rules` (EPL-2.0, `d444062`, four rule sets with their
`LICENSE`), `codeql-jca-model` (MIT, `07502a6`), `qs-knowledge-base-managed` (the KB's Java calls
for the kept libraries, `jdk_internal` and constants left out; C# specs). `scripts/
generate_jvm_param_rules.py --check` turns sonar's static `jca` / `ssl` / `random` rules (102) and
the CrySL arguments sonar does not read (13: `PBEKeySpec` iterations, `PBEParameterSpec`,
`RSAKeyGenParameterSpec`, `AlgorithmParameters`, `Key/TrustManagerFactory`, `SecureRandom`, the
4-argument `SecretKeySpec`) into `params/jvm_rules_pqca.toml`, every rule checked against the KB's
API listing; one upstream rule the listing contradicts (`Mac.getInstance` with 3 parameters) is
left out and named in the file. `params/jvm_rules.toml` (hand-written): Android keystore builders,
JSSE setters, `KeyStore`, `NamedParameterSpec`, `KEM`, PSS / OAEP / MGF1 / DSA / RC2 / ChaCha20
specs, CertPath, `SSLParameters.setNamedGroups`, XML-DSig method URIs. 136 rules in all.

**Engine (extended, not rebuilt).** `managed/jvm_facts.py` (the JVM stack simulation of
`flow.py`) and `managed/dex_facts.py` (the Dalvik register dataflow of `dex_parameters.py`) emit
one fact per watched call -- the shape Ghidra's facts have -- plus the object a call acts on and
the one it makes. `params/bytecode_report.py` applies the shared rules engine (`apply.py`) and
links algorithms through objects (`getInstance("RSA")` -> `initialize(2048)`; a spec or builder
passed to such a call); the report (`engine` `bytecode`, `language` `jvm`) joins
`ScanResult.parameters`, so JVM and Android call sites now have the same `call_sites`,
`parameter_summary`, `describes` and promoted fields as Go and C. Always on (no Ghidra). The
existing evidence path is unchanged. Additive schema: `arity` (overloads), JCA decoders
(`params/jvm_decode.py`). `params/jvm_api.py`: decision points with no parameter, by pattern
and reason.

**1. API coverage** (`scripts/param_api_coverage.py`, asserted by the tests):

| library | decision points | read by a rule | explained (no parameter) | missing |
|---|--:|--:|--:|--:|
| JDK crypto core | 177 | 64 (was 35) | 113 | **0** |
| javax.xml.crypto | 31 | 3 (was 0) | 28 | **0** |
| Android keystore | 15 | 12 (was 3) | 3 | **0** |

**2. Accuracy on the bench** (98 JVM + Android call sites, `call_sites` output):

| | algorithm | key size | mode | padding | hash |
|---|--:|--:|--:|--:|--:|
| JVM before (evidence) | 57/60 | 12/12 | -- | 0/8 | 0/5 |
| **JVM after** | 57/60 | 12/12 | -- | **8/8** | **5/5** |
| Android before | 33/38 | 4/4 | 8/10 | 2/14 | 0/6 |
| **Android after** | 34/38 | 4/4 | **10/10** | **14/14** | **6/6** |

**0 wrong values.** Left: 3 x `PBEWithMD5AndDES` named as the JCA names it (the truth says
PBKDF1; the identification finding uses the JCA name too), 4 x reflective
`getMethod("getInstance").invoke(...)` on Android (not followed). Tests:
`tests/_internal/params/test_jvm_rules.py` (decoders, linking, overloads, both fixtures end to
end -- a class file and its Dalvik twin give the same call sites, nothing unclassified). A
decoder bug the tests caught: `SHA384withECDSA` read as SHA3-84 -- SHA-3 is now recognised only
with its hyphen.

**Next (order of decision 3):** .NET (the 23 bench call sites; `RSAEncryptionPadding`,
`HKDF`, `SslStream`, iterations), then BouncyCastle lightweight API (sonar's dynamic rules ->
CrySL + KB), Tink, the JOSE / jasypt / spring libraries; real apps.

A shared bug the bytecode call sites exposed (the first output to promote a mode and a padding
into a component): `cbom/compiler.py` copied a call site's settled mode and padding into the
component as written (`CBC`, `PKCS7`), which CycloneDX 1.6 / 1.7 reject (their enums are lower
case). They now go through the same `_cyclonedx_mode` / `_cyclonedx_padding` the evidence path
uses (and `PKCS1v15`, the call-site spelling, maps to `pkcs1v15`); Go and C call sites benefit too.

## Results, phase 2: .NET (2026-11-07)

**What was built.** No public rule set reads .NET's crypto API (sonar-cryptography covers Java,
Python and Go; CrySL Java; CodeQL's quantum models C/C++ and Java), so the knowledge base is the
source, read by a generator with `--check` like the JVM one:

- `scripts/generate_dotnet_param_rules.py` reads the KB's BCL rows
  (`CSharp/dotnet_crypto_api_spec.csv`, 242 rows, the namespace-qualified ones) and writes
  `params/dotnet_rules_kb.toml` (237 rules: what each call is -- algorithm, operation, the KB's
  reason as the note) and `params/dotnet_api_generated.py` (98 decision points). A call's
  algorithm is the name the scanner's own .NET identification gives the class (`TripleDES`,
  `SHA256`, `AES` for `AesGcm`), so its call site lands on that component; the KB's hint
  (`HKDF`, `SHA3-256`, `ChaCha20-Poly1305`) only for classes the identification does not name.
- `params/dotnet_rules.toml` (hand-written, 36 rules): the arguments, by overload (`arity`) where
  overloads differ -- `Create(int)` / `Create(ECCurve)`, the `KeySize` / `Mode` / `Padding`
  setters, `EncryptCbc/Ecb/Cfb` (mode implied, padding read), `AesGcm` / `AesCcm` key length and
  tag size, `RSA.Encrypt/Decrypt/SignData/SignHash/VerifyData/VerifyHash` (padding and hash,
  `OaepSHA256` gives both), `ECDsa.SignData/VerifyData`, `ECDiffieHellman.DeriveKeyFromHash`,
  `Rfc2898DeriveBytes` (salt size, iterations, hash; SHA-1 implied where the overload has no
  hash), `Rfc2898DeriveBytes.Pbkdf2`, `PasswordDeriveBytes`, `HKDF.DeriveKey/Extract/Expand`,
  `RandomNumberGenerator.GetBytes`, `CryptoConfig.CreateFromName` and the `*.Create(string)`
  name factories, `SslStream.AuthenticateAs*` and the `SslProtocols` / `SecurityProtocolType`
  setters (TLS versions). Enum values are dotnet/runtime's (MIT).
- `managed/cil_facts.py`: facts from the same CIL stack simulation as the resolver
  (`cil_flow.simulate`); static properties are read by name (`HashAlgorithmName.SHA256`,
  `RSASignaturePadding.Pss`, `ECCurve.NamedCurves.nistP256`). Names are
  `System/Security/Cryptography/RSA.Create`, constructors `<ctor>`.
- `params/dotnet_decode.py` (9 decoders), `params/dotnet_api.py` (why 11 decision points carry
  nothing of their own), the report through the same `build_bytecode_report` as the JVM
  (`language = "dotnet"`), wired into the pipeline's .NET path. `bytecode_report.py` now merges
  the findings of several rules at one call into one site (the KB's rule says what the call is,
  the overload's rule reads its arguments).

**1. API coverage** (`python scripts/param_api_coverage.py --library dotnet`): 98 decision
points; 22 read by a rule that reads an argument; 76 explained (65 by the KB's own reason --
the class is the algorithm, `Aes.Create()`; 11 by `dotnet_api.py`: the abstract classes'
constructors take nothing, `RSACng.Create(2048)` compiles to `RSA.Create`, `SslStream`'s
protocols are chosen at `AuthenticateAs*`); **0 missing**.

**2. Accuracy on the bench** (23 .NET call sites, `call_sites` output):

| | algorithm | key size | curve | padding |
|---|--:|--:|--:|--:|
| .NET before (evidence) | 18/23 | 12/12 | 0/2 | 0/8 |
| **.NET after** | **22/23** | 12/12 | **2/2** | **8/8** |

**0 wrong values.** The one miss is `n03_cryptoconfig_hard.r2r.exe`: the ReadyToRun apphost is a
native PE with no CIL (the assembly ships beside it), so the managed pass has nothing to read;
the other four builds of the same program give `CryptoConfig.CreateFromName("SHA256")` ->
SHA256. The scorer counts the RNG sample's `OS-RNG` as the scanner's `RandomNumberGenerator`.
Tests: `tests/_internal/params/test_dotnet_rules.py` (generator current, naming, coverage,
21 decoder cases, overloads, defaults, one site per call, the `ParamUsage.dll` fixture end to
end: sizes, ternary, curves, setters linked to `Aes.Create()`, GCM, PBKDF2).

**Next (order of decision 3):** BouncyCastle (Java lightweight API; BouncyCastle .NET's
`*Utilities.Get*` name factories), Tink, the JOSE / jasypt / spring libraries; real apps.
