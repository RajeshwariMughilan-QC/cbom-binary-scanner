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

## B2. Done: Jasypt, Commons Crypto, Spongy Castle, Nimbus JOSE+JWT, jose4j (2026-11-12)

Same method as B1: each library's sources are vendored at pinned releases with the release's
licence (all Apache-2.0), and the rules are derived by `scripts/generate_jvm_param_rules_libs.py`.

- **Jasypt** (1.9.0, 1.9.2, 1.9.3): configurable objects. From the sources, the generator reads:
  - which field each setter assigns (`this.algorithm = algorithm;`);
  - where the code uses that field: `SecretKeyFactory.getInstance(this.algorithm…)`,
    `PBEParameterSpec(…, this.keyObtentionIterations)`, `MessageDigest.getInstance(this.algorithm)`,
    `generateSalt(this.saltSizeBytes)`;
  - each field's default (`= DEFAULT_ALGORITHM`, resolved);
  - the classes whose setters only delegate (String / BigInteger / Pooled variants);
  - the util classes whose constructors configure a core object.

  How each kind of call is read:
  - **Util classes** imply the defaults overridden by their literal setter calls:
    - `BasicTextEncryptor`: PBEWithMD5AndDES, 1000 iterations.
    - `StrongPasswordEncryptor`: SHA-256, 100,000 iterations, 16-byte salt.
    - `Digester`: 1 iteration, no salt.

    A value that a public method of the util class can change later is not implied.
    `ConfigurablePasswordEncryptor` (with `setConfig`) therefore implies nothing.
  - **A bare `new StandardPBEStringEncryptor()`** claims no default. It may be configured later,
    elsewhere or by `setConfig`, so its rule only makes the object tracked.
  - **Engine addition:** a call whose argument names the algorithm (`enc.setAlgorithm(...)`)
    names the object's algorithm, so the object's other setters carry it. When an object is
    given two different names, it gets neither.
  - PBE salt size is not reported: the code overwrites it with the cipher's block size.
- **Commons Crypto** (1.1.0, 1.2.0; 1.0.0 has no tagged licence): the `transformation` argument
  of `CryptoCipherFactory.getCryptoCipher` and `Utils.getCipherInstance`, documented as
  "algorithm/mode/padding". It is read as `Cipher.getInstance`'s is.
- **Spongy Castle**: BouncyCastle with the package renamed to `org/spongycastle/`. The
  lightweight-API tables now take both prefixes. A class compiled against
  `com.madgag.spongycastle:core` 1.58.0.0 gives AES-GCM and HmacSHA256.
- **Nimbus JOSE+JWT** (9.37.3, 10.10): the `JWSHeader` / `JWEHeader` constructors and their
  nested `Builder`s, where the Javadoc says "`alg`: The JWS/JWE algorithm".
  - The `JWSAlgorithm` / `JWEAlgorithm` constants (`RS256 = new JWSAlgorithm("RS256", …)`)
    are read into the generated table, giving 39 constants.
  - Names are given as Python's JOSE rules give them (`jose_alg`: RS256 → RSA-SHA-256).
  - Not read: a JWE header's content encryption (`enc`). It shares the call with `alg`, and a
    call site has a single algorithm field.
- **jose4j** (0.9.3, 0.9.6): `setAlgorithmHeaderValue(alg)` →
  `setHeader(HeaderParameterNames.ALGORITHM, alg)`, plus `setEncryptionMethodHeaderParameter`.
  The setter is declared on `JsonWebStructure`, but compiled code names the subclass. The
  generator reads `extends` and lists every subclass that does not redeclare it.
- **Reader:** nested classes are read as `Outer$Inner`, with comments and strings masked;
  superclasses come from `extends` and imports.
- **Measured:** each library has a class compiled with javac against the real jar, and its d8
  DEX build:

  | Library | Sites |
  |---|---|
  | Jasypt | 15 |
  | Commons Crypto | 2 |
  | JOSE (Nimbus + jose4j) | 6 |

  Class file and DEX agree on every site, with 0 wrong values and nothing unread.

## B3. Done: Tink (2026-11-12)

Tink 1.13.0 and 1.24.0 are vendored with the licence at each release tag. Only the files the
rules read are taken: the key managers, the `*Parameters` classes, `KeyTemplates`,
`KeysetHandle`, and the primitives in `subtle/`, `aead/internal/` and `mac/internal/`.

- **Template names:** `KeyTemplates.get(name)` and
  `KeysetHandle.generateEntryFromParametersName(name)` look `name` up in the registry
  (`ParametersRegistry.globalInstance().get(name)`, checked in their bodies). Each key manager
  fills that registry in `namedParameters()`.
- **Constants:** `KeysetHandle.generateNew` / `generateEntryFromParameters` take a
  `Predefined*Parameters` constant.
- **How a name or constant is read:** the generator follows it, through `exceptionIsBug(() -> …)`,
  to the parameters builder. It reads the builder's literal setter values:
  - `setKeySizeBytes` and the derived / AES key-size setters → key size in bits (a derived AES key
    wins over the input key material it comes from);
  - `setModulusSizeBits` → key size;
  - `setTagSizeBytes` → tag size; `setIvSizeBytes` → nonce size; `setSaltLengthBytes` → salt size;
  - the hash setters → hash (in the scanner's own spelling); `setCurveType(NIST_P384)` → P-384.

  A value that is not a literal is not read.
- **Result:** 68 template names and 43 constants. Each must read the same in both releases or the
  build stops. Tink's own choices come through as written, for example `ECDSA_P384` uses SHA-512.
- **The one hand table:** parameters class → algorithm (and the mode or padding the class fixes).
  Each entry is checked, at every release, against the JCA string or class in Tink's primitives
  that implements it:
  - `getInstance("AES/GCM/NoPadding")` for AES-GCM;
  - `hash + "withRSA"` for RSA-PKCS1;
  - `withRSA/PSS` for RSA-PSS;
  - `withECDSA` for ECDSA;
  - `class Ed25519Sign` for Ed25519.

  Not mapped, and therefore not read: AES-GCM-SIV (only 1.24.0 has the evidence), X-AES-GCM, HPKE,
  ECIES, JWT and key derivation.
- **Measured:** `TinkUsage` was compiled against tink 1.24.0 (with protobuf), as a class file and
  as DEX. Each gives 4 of 4 sites correct, 0 wrong and nothing unread.

## B4. Done: NSec, libsodium-core (Sodium.Core), Microsoft.IdentityModel.Tokens (2026-11-12)

The C# sources are vendored from GitHub release tags with the MIT licence at each tag:

| Library | Releases |
|---|---|
| NSec | 24.4.0, 26.4.0 |
| libsodium-core | v1.3.5, v1.4.0 |
| IdentityModel (credential classes only) | 7.7.1, 8.23.0 |

The rules come from `scripts/generate_dotnet_param_rules_libs.py`, which has a C# reader for
classes, constructors, methods, getters, consts, enums and namespaces. They are written to
`params/dotnet_rules_libs.toml`.

- **No algorithm table:**
  - A libsodium binding is what the libsodium functions its code calls are, read through
    this scanner's own unscoped libsodium rules.
  - Functions shared with sibling classes are set aside first, which is how Ed25519ph and
    Ed25519 are told apart.
  - The fields those rules imply, where every function agrees, come along: HMAC's hash,
    AES-256-GCM's key / nonce / tag.
  - Unscoped means `crypto_pwhash_str` is "Argon2". The binding does not say which libsodium
    release it runs against (Argon2i before 1.0.15, Argon2id after).
- **NSec algorithm properties:** `AeadAlgorithm.Aes256Gcm` compiles to a call of
  `get_Aes256Gcm`, and that call is the site.
  - Sizes come from the literal the property passes its class's constructor, by the
    constructor's own parameter names: `new Sha512(256 / 8)` gives `hashSize` → output size,
    and `macSize` → tag size.
  - A size the constructor takes as a parameter is never filled from libsodium's default.
    `HmacSha512`'s key is NSec's 64 bytes, not libsodium's 32.
- **Sodium.Core:**
  - Every public static method gets the algorithm of the functions it (or the overloads it
    forwards to) calls.
  - Its own parameters that reach a libsodium argument are read as the libsodium rule reads
    them: `opsLimit` → iterations, `memLimit` → memory in bytes, `(int)alg` → the algorithm.
    `ArgonAlgorithm`'s members are libsodium's own constants.
  - `PasswordHash`'s `StrengthArgon` gives one rule per enum value. Each applies only when the
    argument is exactly that value (`when`), with the limits its `switch` case assigns: for
    example, Moderate is 6 passes and 128 MiB.
- **IdentityModel:** the `SigningCredentials(key, algorithm)` / `EncryptingCredentials(key, alg,
  enc)` constructors, by the documented parameter (`<param name="algorithm">`). The value is a
  JOSE name or an XML-DSig URI, decoded as the JVM and Python rules decode them.
- **CIL walker fix:** `conv.i4` / `conv.i8` / `conv.i` now keep a constant. Before, C#'s `5` for
  a `long` parameter (`ldc.i4.5; conv.i8`) was lost. The unsigned and narrowing conversions stay
  opaque.
- **Not read:**
  - NSec's `Argon2Parameters` / `ScryptParameters`: structs filled by field stores.
  - Sodium.Core's scrypt strengths: the libsodium rule derives N/r/p from opslimit together
    with memlimit.
  - HKDF in NSec: it calls no libsodium function directly.
  - A JWE's `enc`: one algorithm per call site.
- **Measured:** `LibUsage.dll` was built with SDK 8.0.400 against NSec 24.4.0, Sodium.Core 1.4.0
  and IdentityModel 8.23.0. It gives 11 of 11 sites correct, 0 wrong and nothing unread.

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
