# 0008 — Key size, curve and mode in managed code (W3)

**Written:** 2026-10-02, alongside the implementation (the code was started on the
strength of the roadmap's W3 text and the JDK/.NET API reading below; this dossier records
that reading and corrects the plan where it was wrong). **For:** `managed/jca_parameters.py`,
`dex_parameters.py`, `dotnet_parameters.py` and the correlator/CBOM changes.

## The measured problem

Roadmap section 2 item 4: RSA-1024 and RSA-4096 "look identical" because the algorithm name
is in `KeyPairGenerator.getInstance("RSA")` and the key size is in a different call,
`initialize(int)`, on the object the first one returned; the same for `ECGenParameterSpec`,
`KeyGenerator.init`, `new SecretKeySpec(...)`, and, on .NET, `RSA.Create(1024)` and
`aes.KeySize = 256`. On the managed fixtures the scanner found the algorithm and no
parameter at all, and the correlator then merged every `RSA` finding into one asset.
Measured on the fixtures added here (`ParamUsage`): before this work none of the findings
carried a key size, curve, mode or hash from a parameter call (the resolvers did not read
those calls, and the .NET type-reference findings had no method). After: 19 of 28 JVM
findings, 18 of 24 DEX findings and 13 of 19 .NET findings carry one; the remainder
(`SecureRandom`, keystore, trust/key manager, KEM, `SHA256.Create()`, ...) have no parameter
to carry.

## Prior art, verified

- **JDK API** (java.security, javax.crypto, java.security.spec, javax.crypto.spec) is the
  specification of which argument carries what; `jca_parameters.py` lists only overloads
  whose meaning is fixed by it (`KeyPairGenerator.initialize(int)`, `RSAKeyGenParameterSpec(int,
  BigInteger)`, `PBEKeySpec(char[], byte[], int, int)` key length is the fourth argument, ...).
- **PQCA sonar-cryptography (Apache-2.0)** — licence recorded in
  `vendor/sonar-cryptography/2026-09-26/LICENSE.txt` (read: Apache License 2.0). Read as a
  cross-check on 2026-10-02, not imported: its JCA detection rules directory
  (`rules/detection/jca/`) is organised as `keygenerator` {GetInstance, Init,
  KeyPairGeneratorGetInstance, KeyPairGeneratorInitialize}, `keyspec` {PBEKeySpec,
  SecretKeySpec, DESKeySpec, DESedeKeySpec, DH/DSA/EC private key specs}, `algorithmspec`
  {ECGenParameterSpec, DHGenParameterSpec, GCMParameterSpec, IvParameterSpec, MGF1/PSS
  specs}, `algorithmparametergenerator`, `keyagreement`, `keyfactory`, `mac`, `signature`.
  That agrees with the classes tracked here; the one it lists that this table lacked,
  `DHGenParameterSpec`, was added. `DESKeySpec`/`DESedeKeySpec`, `GCMParameterSpec` (tag
  length) and the MGF1/PSS specs are not tracked: none carries a key size or curve.
- **GitHub CodeQL Java crypto models (MIT)** and **dotnet/runtime (MIT)** — licences from
  the roadmap's source register (read from the actual files 2026-09-30). The .NET API was the
  reference for the overloads (`RSA.Create(int)`, `ECDsa.Create(ECCurve)`, `AesGcm(byte[],
  int)`) and for the `CipherMode` / `PaddingMode` enumerator values (CBC=1, ECB=2, OFB=3,
  CFB=4, CTS=5; None=1, PKCS7=2, Zeros=3, ANSIX923=4, ISO10126=5).
- **Not used:** CROSSINGTUD CrySL rules (licence unverified in the register), CogniCrypt
  (EPL; not read).

## Their numbers, failure modes

None of the sources publishes a recall figure for this extraction, so none is imported. The
failure modes that shaped the design are ours and were measured on real compiler output:

1. **Register reuse.** `d8` reuses registers: two `KeyPairGenerator`s in one method share v0
   and v1, so the linear accumulator the DEX resolver uses for *strings* (correct for "may
   have held any of these literals") attributes both sizes to both generators. Sizes need a
   real forward dataflow, which `dex_parameters.py` runs over androguard's basic blocks.
2. **Values built across a branch on the operand stack.** `RSA.Create(strong ? 4096 : 2048)`
   and `Cipher.getInstance(gcm ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding")` resolved to
   whichever arm came last in the bytecode. Roadmap W3 lists this as "ternary merging in the
   JVM simulator". Fixed for JVM and CIL by decoding branch targets and merging the stack at
   join points; backward jumps (loops) are not followed.
3. **Object identity.** The size is on a call to an object; the finding is on the call that
   made it. The simulators tag an object with the instruction that created it and carry the
   tag through `dup`, locals, arguments and a few result-inheriting calls (`generateKey()`,
   `generateKeyPair()`, `KeyPair.getPrivate()`).

## Adopt / reject

- **Adopt:** one table of call meanings shared by JVM and DEX (`jca_parameters.py`); a
  parallel .NET table keyed by type name *and* namespace; one finding per distinct key size;
  object tokens in the simulators; `invokedynamic` `makeConcatWithConstants` evaluated from
  the `BootstrapMethods` recipe (a known `int` renders as its digits, so `"SHA-" + n`
  resolves); Android `KeyGenParameterSpec.Builder` as a spec assembled by chained calls.
- **Correlator and CBOM:** the group key becomes (type, name, key size, curve), so RSA-1024
  and RSA-4096 are separate assets; the component is named `RSA-1024` (plain-letter names
  only) with `parameterSetIdentifier` set, and the curve rides in `curve`. Findings with no
  stated parameters group exactly as before.
- **Reject:** inventing a default key size (JDK 8 defaults RSA to 1024, JDK 11+ to 2048; an
  unstated size stays unstated); following a generator held in a field across methods;
  reporting `SunX509`/`PKIX` as anything but a trust/key-manager *algorithm string*.

## What is not done

- .NET 10 `MLKem`/`MLDsa`/`SlhDsa`: implemented and tested on hand-built IL only; the SDK on
  this machine is 8.0.400 and cannot compile them. Not verified against a real assembly.
- Cross-method and field-held generators; `KeyStore` type is reported but its password
  protection is the artifact-config scanner's job.
- `Cipher` key sizes through `KeyFactory`/`KeySpec` round trips; `Signature` curves from keys
  loaded from files.
- The roadmap's gate figures (JVM 16/16, DEX 20/20, .NET 14/14) refer to a 40-input blind
  benchmark that is not in the repository. The gate here is the equivalent on the fixtures
  that are: 22 JVM methods (28 findings), 18 DEX methods (24 findings; the DEX result is
  asserted identical to the JVM result on the same Android source) and 18 .NET methods (19
  findings), every one carrying the parameter its source states.
