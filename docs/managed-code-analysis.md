# Managed code analysis (Phase 5: M2 — JVM + .NET; gap-closure Phase 1 — Android DEX)

Source: `src/cbom_binary_scanner/_internal/managed/`. Design grounded in real evidence, not
assumed — see `docs/decisions/0004-managed-code-resolver-evidence.md` for the real
BouncyCastle jar findings that shaped this, including a real bug the jar validation caught
and fixed before this was called done.

## JVM classfile parsing (`classfile.py`, `jvm_opcodes.py`)

A real JVM Specification §4/§6.5 parser: constant pool (UTF8, Class,
NameAndType, Fieldref/Methodref/InterfaceMethodref, String, Long/Double's two-pool-slot
quirk, and the rarer MethodHandle/Dynamic/InvokeDynamic tags), field `ConstantValue`
attributes, and method bytecode disassembled into a flat `Insn` stream covering exactly
`ldc`/`ldc_w`, `getstatic`, the four `invoke*` forms, `astore`/`aload`, `new`, and
`areturn` — not a general-purpose disassembler. `jvm_opcodes.py`'s length table is complete
for every standard opcode (including the three genuinely variable-length ones —
`tableswitch`, `lookupswitch`, `wide`), because an unrecognized opcode anywhere in a real
method desyncs every instruction after it; hitting one stops disassembly of that method
rather than guessing a length (all input is hostile).

**Tested against real, `javac`-compiled bytecode**, not hand-typed bytes: a fixture
(`tests/fixtures/managed/java_src/CryptoUsage.java`) exercising a direct `ldc`+`invoke`
call, javac's compile-time-constant field inlining (confirmed via `javap` disassembly —
javac inlines a `static final String` at every use site regardless of cross-class or
cross-compilation-unit boundaries, so `getstatic`-based field resolution is only needed for
the rare non-constant-initializer case), a divergent `if`/`else` branch feeding a shared
local slot, a chained getter call, a `native` method, and a reflective `Class.forName`
call.

## Cross-class resolver (`resolver.py`, `flow.py`)

Resolves three real, observed shapes (ADR 0004), in order of real coverage:

1. **Direct adjacency** — a literal pushed immediately before a JCA factory call
   (`Cipher.getInstance`, `MessageDigest.getInstance`, ...). The dominant real pattern.
2. **Divergent branches into a shared local slot** — both values are reported, never one
   guessed over the other (a real pattern found in BouncyCastle's own
   `PBEPBKDF2$BasePBKDF2`, not a hypothetical).
3. **Chained getters, same class or a different parsed class in the same containment unit,
   bounded to 3 hops** — with a depth bound and a cycle guard (all input is hostile: a
   pathological or adversarial call graph must not cause unbounded work).

`flow.py` holds the generic value-flow engine (slot tracking, bounded cross-class chain
resolution) shared by the resolver and the reflection detector — neither module's
JCA/reflection-specific logic lives there.

**A real bug, caught by validating against the real BouncyCastle jar (5,358 real classes,
0 parse failures), not by the hand-built fixtures alone**: the naive "value immediately
before the call" heuristic misattributed a `getInstance(algorithm, "BC")` call's provider
name as the algorithm — 72 findings, every one confidently wrong (`"BC"`, `"BCPQC"`,
`"X.509"` reported as algorithms). Fixed by inspecting the callee's method descriptor and
only trusting the heuristic for the shapes it can safely handle
(`_algorithm_argument_offset` in `resolver.py`); a `getInstance(algorithm, Provider)`
overload — where the second argument can take an arbitrary instruction sequence to
construct — stays honestly `UNRESOLVED_CRYPTO_CALLS`. After the fix: 54 real,
correctly-attributed findings (`Dilithium`, `ECDSA`, `Ed25519`, `Falcon`, `RSA`, several
`SHA*withRSA`/`SHA*withECDSA` signature suites), all correctly demoted to
`LIBRARY_DECLARED` (every matched class lives under `org/bouncycastle/`). Full details and
numbers: `docs/decisions/0004-managed-code-resolver-evidence.md`'s "Step 2 validation"
section.

**Provider/consumer demotion**: a class in a known JCA-provider package
(`org/bouncycastle/`, `sun/security/`, `org/conscrypt/`, ...) gets `LIBRARY_DECLARED`
instead of `CALL_SITE` — it's registration-internal code, not application usage.

**What stays honestly unresolved, never guessed**: a value built from string concatenation
of a non-constant part, loaded from external config/resources, or requiring actual
execution to know.

## Reflection detector (`reflection.py`)

`Class.forName(String)` whose class-name argument resolves (via the same bounded engine)
is fully known — no separate finding needed. When it doesn't resolve, staying silent is
the failure mode this module exists to prevent: a reflective crypto call that goes
undetected reads as "no crypto here," a false negative dressed up as a clean scan. An
unresolvable call emits a low-confidence, family-only finding
(`FamilyOnlyTier.REFLECTION_UNVERIFIED`, always `LOW` confidence — more unresolved
reflective calls is not stronger evidence of anything specific). The three-argument
overload (`Class.forName(String, boolean, ClassLoader)`) is always treated as unresolved:
its `ClassLoader` argument, like the JCA resolver's `Provider`-object case, can take an
arbitrary instruction sequence to construct, so a fixed backward offset can't safely locate
the class name past it.

Validated against the real BouncyCastle jar: 5 genuine dynamic-dispatch reflection sites
across all 5,358 classes (`DRBG.findSource`, `X509Util.getImplementation`,
`BouncyCastlePQCProvider$2.run`) — plausible and small, no false-positive flood.

## Native-delegation detector (`native_delegation.py`)

A `native`-declared method plus a same-class `System.loadLibrary`/`System.load` call is
the JVM-to-native bridge — this module detects the co-occurrence and resolves the library
name via the same bounded engine, handing back a structured `NativeDelegation` (never
analyzing native bytes itself). **Scope, stated honestly**: only the same-class case is
detected, matching the real, dominant convention (the loading call sits in the same
class's own `static { }` block). A native method whose library is loaded from a different,
central loader class is a real but distinct pattern this module does not detect — a known
gap, not a silent claim of completeness.

## .NET metadata (`dotnet_metadata.py`)

A real ECMA-335 II.22/II.24 tables-stream reader — coded-index and heap-index widths
computed from the stream's own row-count header, not guessed — reading the
`TypeRef`/`TypeDef`/`MethodDef`/`MemberRef`/`StandAloneSig` tables plus the `#Blob` and
`#US` heaps (every intervening table in file order — `Field`, `Param`, `InterfaceImpl`,
`Constant`, `CustomAttribute`, `FieldMarshal`, `DeclSecurity`, `ClassLayout`, `FieldLayout`
— is walked past by row size alone, its contents never needed). **Cross-checked against
`System.Reflection.Metadata.PEReader`/`PEReader.GetMethodBody`** (the real BCL metadata
reader) reading the same fixture assemblies: `CryptoUsage.dll` (20 TypeRefs / 2 TypeDefs)
and `CryptoIl.dll` (the .NET IL phase's own fixture — every `MethodDef` row's IL bytes,
tokens, and RVA cross-checked byte-for-byte).

A reference to a concrete BCL algorithm type (`Aes`, `SHA256`, `RSA`, ...) is real, if weak,
evidence — `SpecificAlgorithmTier.DECLARATION_ONLY`, the weakest specific-algorithm tier
this project's confidence table already defines (the type is available, not confirmed
instantiated or invoked). A crypto-namespace type this module doesn't recognize as a
concrete algorithm (`ICryptoTransform`, `HashAlgorithm`, `SymmetricAlgorithm`, ...) is
infrastructure, not itself an algorithm claim, and is deliberately not reported — reporting
it would repeat the exact "confidently wrong" mistake the BouncyCastle jar validation
caught, just on the .NET side.

## CIL disassembly and resolver (`cil_opcodes.py`, `cilfile.py`, `cil_flow.py`, `dotnet_resolver.py`)

The .NET analog of the JVM classfile→flow→resolver chain, same architecture, same bounded
(3-hop, memoized, cycle-guarded) design — built to close the exact gap the section above
used to leave open: `CryptoConfig.CreateFromName(name)` and the other legacy name-driven
factories (`HashAlgorithm.Create`, `SymmetricAlgorithm.Create`, `AsymmetricAlgorithm.Create`,
`KeyedHashAlgorithm.Create`, `ECDsa.Create`, `CngAlgorithm`'s constructor) are .NET's
structural analogue of `Class.forName` — previously invisible, since `dotnet_metadata.py`
alone can see "this assembly references `CryptoConfig`" but nothing about how it's called.

`cil_opcodes.py` covers every assigned one- and two-byte CIL opcode (ECMA-335 Partition
III) — an exhaustive completeness sweep over the full opcode space (mirroring
`jvm_opcodes.py`'s own test) caught four real off-by-one range bugs during construction
(`ldc.i4.8`, `conv.ovf.i.un`/`conv.ovf.u.un`, `not`, and the `ldstr`/`castclass`/`isinst`
stack-effect table entirely missing) before any of them reached real bytecode. `cilfile.py`
reads a `MethodDef`'s tiny/fat header, disassembles its IL into an `Insn` stream, and
resolves every `call`/`callvirt`/`newobj` token directly to a metadata row (a same-assembly
`MethodDef` row is checked for a captured body — recursion stops honestly if it has none,
e.g. abstract/extern/P-Invoke). `cil_flow.py` simulates the operand stack — CIL's argument
and local-variable slots are tracked in two separate tables (unlike the JVM's single
combined array) — with the same documented, deliberately-unfixed limitation as `flow.py`:
a value merged directly on the operand stack across a branch resolves to the last-pushed
literal only, while the same merge through a local slot resolves both.

**Real fixture, not hand-built bytecode** (`tests/fixtures/managed/dotnet_dll/CryptoIl.dll`,
`dotnet build -c Release`, SDK 8.0.400): a direct string literal, a compiler-folded `const
string`, a branch merged through a local slot (both `"AES"`/`"TripleDES"` resolved), a
same-assembly cross-method chain (`UseCipher`→`GetAlgorithmName`→`PickName`, 2 hops, within
budget), a bare-parameter passthrough (stays honestly unresolved), a chain four hops deep
(`Hop1`→`Hop2`→`Hop3`→`Hop4`, stopped by the 3-hop bound, not silently guessed), and a real
`abstract` method (RVA 0, confirmed via the ground-truth dump — no body to disassemble,
never invented). Every one of these shapes is verified at three layers: the disassembled
`Insn` stream (`test_cilfile.py`), the simulator's resolved candidates
(`test_cil_flow.py`), and the resolver's actual `EvidenceRecord`/`CoverageRecord` output
(`test_dotnet_resolver.py`) — plus one true end-to-end test through the public `scan()`
entry point (`test_pipeline.py`).

There is no .NET analog of the JVM resolver's provider-internal package demotion: a scanned
assembly calling `CryptoConfig.CreateFromName` is, by construction, application code — the
BCL's own crypto implementation lives in a separate assembly, never a `TypeDef` row in the
file being scanned. Every resolved finding here is `CALL_SITE` tier, unconditionally.

## Android DEX resolver (`dex_resolver.py`)

Gap-closure roadmap Phase 1. Dalvik bytecode, built on **androguard** (Apache-2.0,
in-process) for parsing and instruction decoding rather than a hand-rolled Dalvik opcode
engine mirroring `flow.py`. Routed from `dispatch/router.py` as `AnalyzerTarget.MANAGED_DEX`
on `dex
` magic.

The androguard split was verified, not assumed: a real fixture (`CryptoUsage.java` — the same
source `resolver.py`'s own tests use, compiled through `javac` + `d8` into real Dalvik
bytecode) was analysed with androguard *before* this module was written, to establish which
shapes it already resolves and which it does not:

| Shape | Who resolves it |
|---|---|
| Direct adjacency (`const-string` immediately before a `getInstance`-style `invoke-static`) | androguard's decoded instructions, directly |
| Static-final-field indirection | Nobody needs to — `d8` constant-folds it into a direct `const-string` at compile time, collapsing it into the row above |
| Divergent branches into a shared register | **This module** — androguard's decompiler leaves it unresolved |
| Chained same-class zero-arg getters | **This module** — likewise unresolved by androguard |

**Why a linear accumulator, and no control-flow graph.** `javac`/`d8` compile
`if (x) { v = "A"; } else { v = "B"; }` as two register-writing instructions that both appear,
in textual program order, before the single join-point read of `v` — whichever branch actually
executes. So accumulating every `const-string` write into its target register's candidate list,
never overwriting, and reading that list at the point of use collects both `"A"` and `"B"` in
one linear pass. This is exactly the trick `flow.py`'s `slot_candidates` already uses on the JVM
side, translated to a register machine that has no stack/local-slot distinction to begin with.

Chained getters resolve through a bounded (`_MAX_RESOLUTION_DEPTH`-hop), memoized,
cycle-guarded chase into the callee's own accumulated return-register candidates — the Dalvik
analogue of `flow.py`'s `make_chain_resolver`. It uses androguard's
`Analysis.get_method_analysis_by_name`, and because every `classes.dex` in an APK resolves
through one shared `Analysis`, **multidex works without being special-cased**.

Reflective loads (`Class.forName`) and native delegation (`System.loadLibrary`/`System.load`)
reuse the same register accumulator, detected the way `reflection.py` and
`native_delegation.py` detect their JVM equivalents. The DEX→native bridge therefore feeds
correlator rule 4 with no correlator changes.

**Optional dependency.** `androguard` (the `android` extra) may be absent. `androguard` is
never imported at module scope, so importing this module always works; callers must check
`androguard_available()` and emit `CoverageFlag.ANDROID_LIB_MISSING` instead of calling
`analyze_dex_group()`. Routing is deliberately unconditional — the router always produces a
`MANAGED_DEX` target and the degradation is reported where it actually happens, at analysis
time. Same pattern as `ingest/extract.py`'s `find_spec("rpmfile")` guard.

### Deliberately not covered

This is **bounded DEX crypto-factory resolution, not comprehensive Android crypto analysis** —
state it that way. Not modelled: general Dalvik register movement (`move-object`),
`const-string/jumbo`, full CFG/basic-block analysis, object fields, builder chains, arrays,
obfuscated or decrypted strings, and Kotlin/framework-heavy flows. Android Keystore
*parameter* semantics — purposes, key size, curve, block modes, paddings, authentication
requirements, hardware-backed status — are **not** extracted, which is the gap that matters
most for PQC migration urgency. JNI linkage is filename/sibling-based, not a Java-to-native
symbol or call graph.

## Pipeline wiring (`_internal/pipeline.py`, Step 6)

Every `.class` file the router sends to `AnalyzerTarget.MANAGED_JVM` is deferred into a
group keyed by its immediate containing archive (one `.jar`, typically) rather than
analyzed file-by-file — cross-class resolution and native-delegation detection both need
sibling classes a single extracted file can't provide alone. `.NET` assemblies need no such
grouping — a single assembly file already contains every method its own CIL resolver needs
for cross-method chain resolution, the same way `TypeRef`/`TypeDef` reading is already
whole-assembly. A native-delegation hit
with no matching sibling library present in the same containment unit is reported via
`CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND`, not silently dropped — the matching
`.so`/`.dll` itself, when present, is scanned through the ordinary NATIVE routing path with
no special-casing needed (it's just another extracted file).

**Verified end to end through the actual public `scan()` entry point** (not by calling
each analyzer module directly): a real two-class `.jar` (`CryptoUsage.class` +
`CryptoUsage$AESMappings.class`) produces the real `AES`/`DES`/`RC4` findings across direct
calls, javac-inlined constants, and a cross-method chain, plus the reflection finding and
the honest native-delegation gap (no bundled `.so` in that jar); the real `CryptoUsage.dll`
produces the real `SHA256`/`AES` findings and the `CryptoConfig` name-driven flag;
`CryptoIl.dll` produces real `AES`/`DES`/`TripleDES`/`SHA256` call-site findings resolved
through actual IL, plus the honest `UNRESOLVED_CRYPTO_CALLS` gaps for its parameter-
passthrough and beyond-depth-bound cases.

## What's out of scope, and why

- **Java/Android string encryption.** Flagged as a real limitation, not solved (handoff
  §2.1/§4) — a value the resolver reads is either the real algorithm string or decrypted
  garbage this analysis can't tell apart from a legitimate unrelated string.
- **Object-state tracking** (`KeyGenerator.getInstance("AES")` then `.init(256)` →
  "AES-256"), on either the JVM or .NET side. A real refinement, documented backlog, not
  silently dropped.
- **Full Joern/interprocedural CPG, on either side.** Evidence-gated per ADR 0004: nothing
  sampled from the real BouncyCastle jar required it. A follow-up investigation (prompted by
  a direct challenge to verify, not just assert, this) traced two of the JVM resolver's real
  unresolved BouncyCastle call sites by hand: one (`DefaultJcaJceHelper.createCipher`'s
  argument, traced back through `PKCS12KeyStoreSpi`) is derived from runtime-parsed ASN.1
  data — genuinely unresolvable by any static technique, CPG or not. The other
  (`X509SignatureUtil.getSignatureName`, reached from `X509CertificateObject.verify`) *is* a
  real gap, but not one Joern specifically closes: it's a single-method, branch-dispatched
  multi-literal return (several `ASN1ObjectIdentifier.equals()` branches, each returning a
  different literal), which needs real CFG/basic-block/branch-merge construction — the same
  limitation `flow.py`'s and `cil_flow.py`'s docstrings already name, not an interprocedural
  depth problem. Building that CFG support (a proper graph construction, not a shallow
  patch) is the next scoped candidate, still evidence-gated, still separate from standing up
  an entire new CPG toolchain.
- **A .NET-side reflection detector** analogous to `reflection.py` (e.g. `Activator
  .CreateInstance`/`Type.GetType` by name). Real, plausible, not yet evidence-gated against
  a real corpus the way the JVM reflection detector was.
- **.NET mixed-mode native half.** Already routed to `NATIVE` by Phase 2's `pe.py`; this
  phase adds only the managed-side `.NET` analysis.
- **CIL exception-handler sections, generics (`MethodSpec`), and P/Invoke bodies.** Parsed
  only far enough to skip past correctly (fat headers' `MoreSects` bytes) or recognize as
  out of scope (a `MethodSpec` token resolves to `None`, an honest gap; P/Invoke's RVA-0
  bodies are recorded as bodyless, never invented) — matching the JVM side's own
  no-branch-modeling stance, not a new gap.

## Parameters: key size, curve, mode (W3)

The algorithm name and its security level are usually different calls, so the resolvers
track objects as well as strings. Dossier: `docs/research/0008-managed-crypto-parameters.md`.

- `managed/jca_parameters.py` is the one table of what each JCA call means (which argument of
  `KeyPairGenerator.initialize`, `KeyGenerator.init`, `ECGenParameterSpec`,
  `RSAKeyGenParameterSpec`, `PBEKeySpec`, `SecretKeySpec`, Android `KeyGenParameterSpec.Builder`
  carries a size or curve; which calls link a key to the cipher/signature that uses it). The
  JVM and DEX resolvers share it. `dotnet_parameters.py` is the .NET equivalent, keyed by type
  name and namespace.
- `flow.simulate` / `cil_flow.simulate` tag an object with the instruction that created it and
  carry the tag through `dup`, locals and arguments, track constant `int`s and `byte[]` lengths,
  and merge the operand stack at forward-branch joins (`flag ? 3072 : 2048` reports both).
  `invokedynamic makeConcatWithConstants` is evaluated from its `BootstrapMethods` recipe.
- DEX uses a separate forward dataflow over basic blocks (`dex_parameters.py`) because `d8`
  reuses registers: a write replaces, a join unions.
- One finding is emitted per distinct key size; the correlator keeps `RSA` findings with
  different key sizes or curves as different assets, and the CBOM names them `RSA-1024`,
  `RSA-4096` with `parameterSetIdentifier` set.
- New findings: `SecureRandom` (default, named, strong), `KeyStore` types,
  `TrustManagerFactory`/`KeyManagerFactory` algorithms, `javax.crypto.KEM`, `SecretKeySpec`,
  `AlgorithmParameterGenerator`; on .NET `RSA.Create(1024)`, `new RSACng(4096)`,
  `ECDsa.Create(ECCurve.NamedCurves.nistP256)`, `Aes.Create()` + `KeySize`/`Mode`/`Padding`
  setters, `AesGcm`, `Rfc2898DeriveBytes`, `RandomNumberGenerator`, with the method that made them.
- Limits: a generator held in a field or built in another method is not linked; loops are not
  followed; .NET 10 `MLKem`/`MLDsa`/`SlhDsa` is tested on hand-built IL only.
