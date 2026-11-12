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
