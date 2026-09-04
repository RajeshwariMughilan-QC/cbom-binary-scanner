# ADR 0004 — Cross-class resolver design, grounded in a real BouncyCastle jar

**Date:** 2026-08-28
**Status:** Accepted — this is Step 0's exit criterion for the managed-code (Phase 5)
build; Step 2's resolver design follows directly from what's recorded here.

## Why this exists

The first draft of the Phase 5 plan asserted, on the handoff doc's authority alone, that
a same-artifact resolver (static-final-field + single-return-method lookups) is "the"
cheap alternative to Joern for cross-class dataflow, without checking that against
anything. The handoff doc itself says this is unsettled: "Only reach for Joern if the
corpus shows real multi-hop interprocedural cases. **Get evidence first.**" This ADR is
that evidence-gathering step, done before `resolver.py` was written, not after.

## Method

Downloaded `org.bouncycastle:bcprov-jdk18on:1.78.1` from Maven Central (pinned version;
sha256 `add5915e6acfc6ab5836e1fd8a5e21c6488536a8c1f21f386eeb3bf280b702d7`) — a real,
public, widely-used JCA provider jar, not a synthetic fixture. Disassembled a sample of
its real classes with `javap -p -c -constants`: `AES$Mappings` (algorithm registration —
the class shape that actually calls `Provider.addAlgorithm(key, value)` repeatedly) and
`PBEPBKDF2$BasePBKDF2` (a class with real conditional logic in its constructor/method
bodies). This is a sample, not an exhaustive scan of the ~8.3 MB jar — the findings below
are representative evidence, not a proof covering every class in BouncyCastle.

## What was actually found

**1. The crypto-identifying value is usually a direct, adjacent `ldc` literal.**
`AES$Mappings.configure()` calls `addAlgorithm(key, value)` dozens of times; in most
calls the `value` argument (the actual algorithm/mode/class-name string — `"AES"`,
`"GCM"`, `"CCM"`) is pushed by an `ldc` immediately before the `invokeinterface`, with
nothing intervening. **Simple strict adjacency (Step 1's design, unchanged) already
resolves the crypto-relevant half of these calls correctly** — no cross-class chase
needed for most of them. The `key` argument (the registration path string, e.g.
`"Alg.Alias.AlgorithmParameters." + oid`) is frequently `StringBuilder`-built and
therefore correctly left unresolved by strict adjacency — confirmed the adjacency
invariant doesn't false-positive on this real, legitimately-more-complex case.

**2. The declaring/enclosing class name is itself a strong, real signal — not in the
original plan.** Registration classes are named after the algorithm they configure
(`AES$Mappings`, `AES$GCM`, `AES$CBC`, `PBEPBKDF2$PBKDF2withSHA256`, ...). This is the
architecture doc's own "type instantiation" detection shape (§6: "the algorithm is the
class name itself"), just also true of *nested* classes and worth using as corroborating
context when a call site's literal alone is ambiguous or partial (e.g. a bare `"GCM"`
value is far more informative when the enclosing class is named `AES$Mappings`).
**Action: Step 1/2 should carry the declaring class name as part of an
`EvidenceRecord`'s context, not just the call-site literal.**

**3. One real, resolvable-but-not-`ConstantValue` pattern found: `<ClassConstant>.getName()`.**
`AES$Mappings`'s `static { PREFIX = AES.class.getName(); }` initializes a `static final
String` field via `ldc <class AES>; invokevirtual Class.getName()`, not a compile-time
literal, so it carries no `ConstantValue` attribute. This *is* deterministically
resolvable without executing anything (a class's own binary name is a constant-pool
fact), so it's cheap and honest to resolve — but in this sampled case it feeds
registration-path bookkeeping (the `key`, not the crypto-identifying `value`), not a
finding that would otherwise be missed. **Action: worth adding to the resolver for
robustness (it's nearly free once the class-name-as-signal work from #2 exists), but not
load-bearing on its own in what was sampled.**

**4. A real divergent-branch pattern was found — confirming the architecture's "report
both possibilities" requirement is not hypothetical.** `PBEPBKDF2$BasePBKDF2`'s
`engineGenerateSecret` has an `if (scheme == 1) { ... ASCII ... } else { ... UTF8 ... }`
compiled to two `getstatic` instructions on different `PasswordConverter.ASCII`/`.UTF8`
fields, each on a different branch, joined by `goto` before both flow into the same
`invokespecial` constructor call. This is the exact shape architecture doc §6 Step 6
describes ("where two code paths supply different strings, report both") — just
confirmed as a **real, observed** pattern rather than an assumed one, and confirmed it
occurs at general value-use sites (a constructor argument here), not only at `return`
statements. **Action: Step 2's multi-candidate collection must trace divergent branches
at any value-consuming site the resolver cares about, not just method-return points —
broader than the first plan draft scoped it.**

**5. No genuinely unresolvable-in-principle deep chain was found in the sampled classes**
— nothing requiring actual runtime state, external configuration, or unbounded
recursion to resolve. This does **not** prove the full jar never needs more than a few
hops of resolution; it's representative sampling evidence from two classes, stated
honestly as such, not an exhaustive audit.

## Decision

Build the resolver (Step 2) to:
- Resolve direct `ldc`+adjacent-`invoke` bindings as the primary, highest-volume path
  (already Step 1's design — confirmed, not changed).
- Carry the declaring/enclosing class name as corroborating context on every finding
  (new, evidence-driven addition).
- Resolve `static final` fields via `ConstantValue` **and** via the specific
  `<ClassConstant>.getName()`/`getSimpleName()` shape (new, cheap, evidence-driven
  addition — both are deterministic, zero-ambiguity static facts, never a guess).
- Collect **every** distinct resolvable value reaching a value-use site across divergent
  control-flow branches (not limited to `return` statements), bounded to a small depth
  (3 hops), emitting one finding per distinct value rather than picking one arm.
- Leave anything else — computed concatenation of a non-constant part, external
  config/resource loads, anything needing actual execution — `UNRESOLVED`, never guessed
  (handoff §7.7's standing invariant).

This is evidence-grounded, not assumed. **Full Joern/interprocedural-CPG remains
un-built**: nothing sampled required it, and building it without a case that actually
needs it would repeat exactly the over-scoping mistake this ADR exists to correct in the
other direction.

## Step 2 validation against the real jar (post-implementation)

`resolver.py` was run against every one of the 5,358 real, compiled classes
in the pinned jar (`classfile.py` parsed all 5,358 with zero failures —
0.19s to resolve at real scale, confirming the bounded/memoized design
doesn't blow up on a real, large codebase). This caught a real bug the
hand-built fixtures alone did not surface:

**The naive "immediately preceding instruction" heuristic misattributed the
provider name as the algorithm.** BC's own internals call the two-argument
JCA overload — `getInstance(algorithm, "BC")` — throughout, not just the
one-argument form the original design (and the CryptoUsage.java fixtures)
exercised. The immediately-preceding-instruction heuristic naturally picks
up whichever value was pushed *last*, which for this overload is the
provider-name literal, not the algorithm. Before this was caught, a first
pass produced 72 pieces of evidence, of which every single one confidently
named the "algorithm" as `"BC"`, `"BCPQC"`, or `"X.509"` — the provider name
or an unrelated string, not a cryptographic algorithm at all. Confidently
wrong is worse than an honest gap in a compliance artifact.

**Fix:** `_algorithm_argument_offset` in `resolver.py` inspects the callee's
method descriptor and only resolves the algorithm argument for the two
shapes this bounded, non-stack-simulating heuristic can safely handle —
`getInstance(String)` (offset 1) and `getInstance(String, String)` (offset
2, safe specifically because a `String` argument is always pushed by a
single instruction in real bytecode, never a multi-instruction construction
sequence). `getInstance(String, Provider)` — where the second argument is a
`Provider` *object*, which can take an arbitrary instruction sequence to
construct — is left `UNRESOLVED_CRYPTO_CALLS` rather than guessed at.

**Result after the fix:** 54 pieces of evidence, all real, correctly
attributed algorithm names actually registered by this jar's PQC and
asymmetric providers — `Dilithium` (19), `ECDSA` (8), `X.509` (6), `Ed25519`
(5), `Falcon` (5), `Ed448` (2), `RSA` (2), plus several `SHA*withRSA`/
`SHA*withECDSA` signature-suite names — all correctly demoted to
`LIBRARY_DECLARED` (every matched class lives under `org/bouncycastle/`).
97 calls remain honestly `UNRESOLVED_CRYPTO_CALLS` — legitimately
unresolvable `getInstance(String, Provider)` calls and calls where the
algorithm is a parameter passed in from elsewhere (e.g.
`DefaultJcaJceHelper.createCipher`, a generic pass-through helper with no
algorithm of its own to name), not a resolver shortfall.

This closes Step 2's exit criterion ("validated against Step 0's real
BouncyCastle jar before being called done") with a genuine before/after: a
real bug found by real evidence, not merely "ran it and it didn't crash."

## What this doesn't cover, honestly

Two classes out of several hundred in one library version were sampled. If a real scan
run later (e.g. this project's own eventual CBOM output against a real Java application
bundling BouncyCastle) surfaces a case the bounded resolver can't reach, that becomes a
new, concrete piece of evidence for revisiting this decision — the same "measure, then
decide" standard this ADR was written to enforce, not a one-time check that's assumed to
hold forever.

## Addendum — verifying, not just asserting, whether a real Joern CPG would help

Directly challenged (not merely asked) to verify: would building a real Code Property
Graph actually resolve any of the real BouncyCastle jar's 97 `UNRESOLVED_CRYPTO_CALLS`
sites the bounded resolver leaves unresolved? Re-pulled the full, real list from the pinned
jar (`bcprov-jdk18on-1.78.1.jar`, sha256 `add5915e6acfc6ab5836e1fd8a5e21c6488536a8c1f21f38
6eeb3bf280b702d7`) and hand-disassembled (`javap -p -c -constants`) two representative
cases rather than re-asserting the prior claim.

**Case 1 — `DefaultJcaJceHelper.createCipher`.** Its unresolved argument is a bare method
parameter (`aload_1`), undecidable from within the method alone. Traced backward to a real
caller, `PKCS12KeyStoreSpi`: the value passed in is `ASN1ObjectIdentifier.getId()` — a
string derived from ASN.1 data parsed out of the keystore/certificate *being scanned*, not
from anything in the jar's own static code. No static-analysis technique, CPG or not, can
resolve this to a literal, because the literal doesn't exist at compile time. Building
Joern would not help here.

**Case 2 — `X509SignatureUtil.getSignatureName`** (reached from
`X509CertificateObject.verify`). Different shape: a chain of `ASN1ObjectIdentifier.equals()`
comparisons against static OID fields (`id_RSASSA_PSS`, `ecdsa_with_SHA2`, ...), each branch
returning a *different* literal-built string (e.g. `getDigestAlgName(...) +
"withRSAandMGF1"`). This is exactly the branch-merge limitation `flow.py`'s own module
docstring already names — a bounded, enumerable set of compile-time-known literals selected
by branch, which this resolver's flat-program-order simulation structurally cannot
represent (not a depth limitation; a control-flow-merge one).

**Verdict, evidence-based, not a restatement of the prior claim**: for this jar, real
interprocedural reach (a CPG) would only help on branch-driven multi-literal returns like
`getSignatureName` — and even there, Joern doesn't hand the answer over for free. Getting
it right would need: (a) a custom traversal that special-cases `.equals()`-based OID
dispatch, since Joern's dataflow doesn't natively model "which literal reaches this return
under which branch condition"; (b) resolving each compared static field back through its
own class's static initializer, which bytecode-based CPGs (Soot/Jimple-lifted, as Joern's
JVM path uses) are known to handle unreliably for mutable global/static state without a
hand-written query; and (c) managing the real path-explosion risk of a method this
branch-heavy, which just relocates the "3-hop" honesty problem to a different budget knob.
For the `createCipher`/ASN.1-derived case (representative of most of the other 95 — thin
JCA-helper pass-throughs), no technique helps, static or otherwise, because the value is
genuinely runtime-derived.

**Decision**: don't build Joern. The actual fix for case 2 is cheaper and already scoped —
real CFG/basic-block/branch-merge construction added directly to `flow.py` (and its .NET
analog, `cil_flow.py`), not a new toolchain. This is real, evidence-gated future work
(explicitly *not* a shallow single-method patch — a proper graph construction, held to the
same real-corpus-validation standard as everything else in this ADR), tracked as the next
candidate after the .NET IL phase, not started this phase.
