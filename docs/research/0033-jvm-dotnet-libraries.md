# 0033 — JVM and .NET libraries beyond the platform APIs, and the DEX varargs gap

**Written:** 2026-11-12. **Status:** in progress -- part A done (to be committed with this
dossier), part B the plan (section 4), proceeding on the recommended scope.

## Why

The JVM / .NET passes (0023) read the platform APIs: the JCA (`Cipher.getInstance`), JSSE,
Android Keystore, .NET's `System.Security.Cryptography`. Applications also choose crypto through
libraries whose calls those rules never see: BouncyCastle's own classes, password-encoder and
encryption wrappers (Spring Security, Jasypt), JOSE / JWT libraries (Nimbus, jose4j,
`System.IdentityModel.Tokens.Jwt`), Tink key templates, NSec / libsodium-net.

## A. Done (2026-11-12)

Work started by another agent in this repository and reviewed here; fixes noted.

1. **BouncyCastle lightweight API**, JVM and .NET (`managed/bouncycastle.py`, wired into
   `managed/resolver.py` and `managed/dotnet_resolver.py`): `new AESEngine()` names an algorithm;
   `new GCMBlockCipher(engine)` adds its mode to the engine it wraps; `new HMac(digest)` turns the
   digest into an HMAC; BouncyCastle 1.73+ `newInstance(...)` factories; BouncyCastle's own
   classes skipped (its implementation, not a use). Recall gap before: zero findings for such code.
   *Review fixes:* classes whose output size is a constructor argument report the family, never a
   guessed default -- `SHA3Digest` (was "SHA3-256"; `new SHA3Digest(512)` is SHA3-512),
   `KeccakDigest` (was "Keccak-256"; its default is 288), `SHAKEDigest`, `Blake2b/sDigest`,
   `SHA512tDigest`; `CMac` wraps any block cipher (was "AES-CMAC"); `PSSSigner` named RSA-PSS as
   the rest of the scanner does; the non-existent `KEMGenerator` replaced by `KyberKEMGenerator` /
   `KyberKEMExtractor`. Unit test pins the family names.
2. **Bundled JVM libraries** (`managed/jar_metadata.py`): `META-INF/maven/*/pom.properties` and
   `MANIFEST.MF` name the libraries a jar (and a shaded / nested jar) carries -> the CBOM's library
   inventory; `META-INF` bookkeeping no longer raises `unrecognizedFormat`.
3. **Renamed (obfuscated) jars** (`managed/jvm_obfuscation.py`): >= 8 classes, >= 30% with a 1-2
   character lower-case simple name -> an `obfuscation` coverage gap, never a finding.
4. **Evidence ids unique across units** (`pipeline._unique_evidence_ids`): two jars in one war
   both had `m2-1`, and the CBOM compiler gave one jar's finding the other's parameters (RSA
   reported with AES's GCM mode) -- a wrong-value bug, fixed.
5. **DEX varargs** (`managed/dex_parameters.py`): a `String[]` built by `new-array` +
   `aput-object` or by `filled-new-array` now carries its element strings, so
   `KeyGenParameterSpec.Builder.setBlockModes(KeyProperties.BLOCK_MODE_GCM)` reads `GCM` from DEX
   (it did from class files). The test that pinned the gap (0024) now requires the value.

## B1. Done: Spring Security crypto, rules read from its sources (2026-11-12)

The knowledge base's Java rows are reflection dumps with name-pattern role labels, so they
serve as an index only. The rules come from the library itself.
`vendor/spring-security-crypto-sources/` holds the rule packages of the 5.8.16, 6.5.11 and 7.1.2
`-sources.jar` from Maven Central, with each release tag's Apache-2.0 `LICENSE.txt`.
`scripts/generate_jvm_param_rules_libs.py` reads them and writes `params/jvm_rules_libs.toml`
and `params/jvm_lib_tables_generated.json`.

- **Positions** come from each overload's declared parameter names, at every release. If two
  overloads of one arity can't be told apart by declared type, the build stops; a static-field
  parameter must have its own enum type. BCrypt's `strength` is read at both of its positions
  (`(int, SecureRandom)` / `(BCryptVersion, int)`).
- **Meaning** is checked against code or Javadoc that must match in every release, and the
  rule's note records it:
  - Argon2: `withMemoryAsKB(this.memory)` (memory is in KiB).
  - scrypt: "this is N" / "this is r" (memory = 128·N·r).
  - bcrypt: "the log rounds" (rounds = 2^strength).
  - PBKDF2: `secretKeyFactoryAlgorithm.name()` → `SecretKeyFactory.getInstance`.
  - `AesBytesEncryptor`: `newCipher(this.toString())`, where the enum's string is the Cipher
    transformation, and `SecretKeySpec(..., "AES")`.
- **Fixed values** are taken from the code by a capture group. For example, the 256-bit key
  comes from `new PBEKeySpec(..., 1024, 256)`, implied only where the call passes through a
  constructor that takes a `password`. A `SecretKey` constructor keeps its own key size.
- **Presets** are read from their bodies, with literals, the class's `static final`
  constants and `1 << n` resolved:
  - `defaultsForSpringSecurity_v*()`;
  - `Encryptors.stronger/standard/delux/text/queryableText`, through one factory hop and the
    constructor's own `this(...)` delegation;
  - a constructor that is alone at its arity and only delegates.

  A preset must read the same in every release that has it. Where a release has the member
  but its body could not be read, the rule is dropped.
- **Scanner changes:**
  - Class files and DEX now pass a `getstatic` / `sget-object` argument as a static-field
    value (`{"sym": owner.FIELD}`).
  - New decoders: `jca_hash_static` (an enum constant's JCA name → hash), and
    `static_jca_mode` / `static_jca_padding` (enum constant → its wrapped transformation, via
    the generated table).
- **Bug fixed on the way:** the DEX walker shifted `const/high16` literals left by 16 bits even
  though androguard (≥ 4.1.4, the pinned minimum) already does. So `1 << 16` in Android code was
  read as `1 << 32`, a wrong value.
- **Measured:** `tests/fixtures/managed/java_src/SpringPasswords.java` was compiled with
  javac 21 against spring-security-crypto 6.5.11 and run through d8 35.0.0. It has 13 call
  sites covering every constructor family, preset and encryptor factory. The class file and
  the DEX each give 13/13 sites with all values correct, 0 wrong and nothing unread.
- **Not read, by design:**
  - `AesBytesEncryptor(password, salt, ivGenerator)`: it shares arity 3 with the `SecretKey`
    overload, and a call's symbol carries no descriptor.
  - `BCryptPasswordEncoder()`: `this(-1)`, where -1 means "default"; not interpreted.
  - `Pbkdf2PasswordEncoder` hash width.

## B. Plan

The KB (`Java/crypto_api_spec/java_crypto_api_spec.csv`, commit `cd86e31`) was harvested from
every public member (1,700+ "decision" rows across these libraries, e.g. Jasypt's
`CommonUtils.fromHexadecimal`): it is a cross-check, not the coverage denominator. The rules
are curated per library, each argument position checked against the library's own signature
(the KB's `parameter_types` column), licences all permissive (MIT / Apache-2.0):

| Library | Calls read | Fields |
|---|---|---|
| Spring Security crypto | `BCryptPasswordEncoder(strength[, ...])`, `Pbkdf2PasswordEncoder(secret, saltLength, iterations, algorithm)`, `Argon2PasswordEncoder(saltLength, hashLength, parallelism, memory, iterations)`, `SCryptPasswordEncoder(cpuCost, memoryCost, parallelization, keyLength, saltLength)`, `Encryptors.stronger/standard/text` | algorithm, iterations, memory_cost (bytes), parallelism, salt / output size |
| Jasypt | `setAlgorithm(String)` on the encryptors / digesters, `setKeyObtentionIterations(int)`, `setSaltSizeBytes(int)` | algorithm (PBE names parsed as the JCA's), iterations, salt size |
| Nimbus JOSE+JWT, jose4j, .NET `System.IdentityModel.Tokens.Jwt` | `JWSAlgorithm.RS256` / `JWEAlgorithm.*` / `EncryptionMethod.*` constants, `JWSHeader(alg)`, jose4j `setAlgorithmHeaderValue(...)`, .NET `SigningCredentials(key, SecurityAlgorithms.*)` | algorithm, hash, padding, curve (the existing `jose_alg` decoder) |
| Tink (Java) | `KeyTemplates.get("AES256_GCM")`, the `*KeyTemplates.*` constants | algorithm, key size, mode |
| Commons Crypto | `Utils.getCipherInstance(transformation, ...)` | the JCA transformation decoder |
| Spongy Castle | the BouncyCastle tables under `org/spongycastle/` | as BouncyCastle |
| NSec, libsodium-net | `AeadAlgorithm.Aes256Gcm`, `SignatureAlgorithm.Ed25519`, `PasswordHash.ArgonHashString(..., strength)` | algorithm, Argon2 strength preset |

Not planned: Apache XML Security (its URIs already go through the XML-DSig decoders of 0023),
Conscrypt (a JSSE provider: its TLS settings are the JSSE calls already read).

**Measurement:** crypto-bench JVM / Android / .NET generators gain one sample per library call
above, truth from the source; wrong = 0; the negative gate unchanged.
