# CBOM Binary Scanner — Architecture Documentation

## Table of contents

1. [What we are building and why](#1-what-we-are-building-and-why)
2. [Why this is technically hard](#2-why-this-is-technically-hard)
3. [Architecture at a glance](#3-architecture-at-a-glance)
4. [Module M0 — Ingestion and Expansion](#4-module-m0--ingestion-and-expansion)
5. [Module M1 — Format Dispatcher](#5-module-m1--format-dispatcher)
6. [Module M2 — Managed Code Analyzer](#6-module-m2--managed-code-analyzer)
7. [Module M3 — Native Binary Analyzer](#7-module-m3--native-binary-analyzer)
8. [Module M4 — Artifact and Configuration Scanner](#8-module-m4--artifact-and-configuration-scanner)
9. [Module M5 — Software Composition Analysis](#9-module-m5--software-composition-analysis)
10. [Module M6 — Dynamic Analysis](#10-module-m6--dynamic-analysis)
11. [Module M7 — Evidence Correlator](#11-module-m7--evidence-correlator)
12. [Module M8 — PQC Classifier and Output](#12-module-m8--pqc-classifier-and-output)
13. [Module X1 — Knowledge Base and Signature Compiler](#13-module-x1--knowledge-base-and-signature-compiler)
14. [Supporting services X2 and X3](#14-supporting-services-x2-and-x3)
15. [What we build vs. what we integrate](#15-what-we-build-vs-what-we-integrate)
16. [Honest limitations](#16-honest-limitations)
17. [Delivery plan](#17-delivery-plan)
18. [Glossary](#18-glossary)

---

### 1. What this module does

Our platform will produce CBOMs from several sources: network traffic, key stores,
source code, and **compiled binaries**. This document covers the binary scanner.

**Input:** a compiled binary, archive, container image, firmware image, or application
package.
**Output:** a CycloneDX CBOM listing the cryptographic assets found, each with a
confidence level and an explanation of the evidence behind it.

---

## 2. Why this is technically hard

This section explains the core technical difficulty. Understanding it explains most of
the architecture decisions that follow.

### Compilation destroys information

When source code is compiled into a binary, information is progressively thrown away.
Think of it as four layers, each harder than the last:

**Layer 1 — Source code.** Everything is readable. A line like
`Cipher.getInstance("AES/GCM")` says exactly what it does. Finding cryptography here is
close to a text search.

**Layer 2 — Managed bytecode (Java `.class`, .NET `.dll`, Android `.dex`).** Compiled,
but the format was designed for a virtual machine to interpret, so it keeps its
structure. Method names survive. Class references survive. Text strings survive. Every
function call is explicit and unambiguous. This is harder than source, but still very
tractable.

**Layer 3 — Native machine code (`.exe`, `.so`, `.dylib`).** This is where it gets hard,
for several compounding reasons:

- The file is a flat stream of bytes. There are no markers saying "a function starts
  here" or "this is code, that is data." A tool has to *infer* it, and can infer wrong.
- Function names are usually removed ("stripped"). `encryptBlock()` becomes address
  `0x401a30`.
- The compiler's optimiser aggressively rewrites code: reordering instructions, merging
  functions into their callers, unrolling loops, substituting different instructions for
  the same operation. Two binaries built from *identical source* with different
  compilers or optimisation settings can look completely different.

**Layer 4 — Firmware and unusual architectures.** All of Layer 3's problems, plus
non-standard processor types (ARM, MIPS, RISC-V), vendor toolchains, and frequently
deliberate obfuscation.

### The consequence

At Layer 2, "does this code call the AES function with a 256-bit key" is a question with
a definite answer. At Layer 3, the same question is an open research problem. The best
published academic result achieves about **83% accuracy** on clean binaries and about
**55%** on deliberately obfuscated ones. That is the state of the art, not a shortfall
in our engineering.

**This is why the architecture uses layered evidence rather than a single detector.** No
single technique is good enough. Several mediocre techniques that agree with each other,
combined with an honest confidence score, are far more useful than one technique
pretending to be certain.

### What is genuinely impossible

To set expectations correctly, some things cannot be found by any static analysis, ours
or anyone else's:

- **VM-based protectors** (Themida, VMProtect). These convert a program into a custom,
  randomly-generated instruction set interpreted at runtime. No published technique
  reliably recovers the original logic. We detect these and report "protected, not
  analysable" rather than guessing.
- **Code that does not exist in the file** — generated at runtime, decrypted into
  memory at startup, or downloaded. There are no bytes to analyse.
- **Cryptography performed elsewhere** — calls to a hardware security module, a TPM
  chip, or a cloud service like AWS KMS. We can detect that the call is made, but the
  actual cryptographic operation happens outside the binary.

Our answer to all three is the same: **detect and label the boundary honestly**, and
where a runnable environment is available, use the dynamic analysis module (M6) to cover
what static analysis structurally cannot.

---

## 3. Architecture at a glance

### The pipeline

```
                        Input artifact
                              |
                    M0  Ingestion & Expansion
                        (unpack everything)
                              |
                    M1  Format Dispatcher
                        (identify and route)
                              |
        +---------------+-----+-----+---------------+
        |               |           |               |
       M2              M3          M4              M5
    Managed          Native     Artifacts         SCA
     code           binaries    & config      (library ID)
        |               |           |               |
        +---------------+-----+-----+---------------+
                              |
                    M7  Evidence Correlator          <----+
                    (merge, cross-check, score)            |
                              |                            |
                              |                     M6  Dynamic
                              |                     Analysis
                              |                     (optional)
                              |                            |
                              +----------------------------+
                              |
                    M8  PQC Classifier & Emitter
                              |
                        CycloneDX CBOM
```

Supporting these throughout:

- **X1 — Knowledge Base and Signature Compiler.** The database of what cryptography
  looks like in compiled form. Feeds detection rules to M2, M3, M5 and M8.
- **X2 — Budget Scheduler.** Enforces time and memory limits so no single file can hang
  the pipeline.
- **X3 — Evaluation Harness.** The test corpus and measurement system that tells us
  whether any of this actually works.

### One structural decision worth highlighting

**M2, M3, M4 and M5 run in parallel on the same artifact. They are not alternatives.**

A single Android app legitimately produces:
- Java/Kotlin bytecode evidence (M2)
- native `.so` library evidence (M3)
- embedded certificate evidence (M4)
- "this bundles OpenSSL 3.0.2" evidence (M5)

...all at once. Most existing tools pick one lane and miss the rest. Running all four
and then reconciling them is a large part of what makes our output better.

### Where the value concentrates

Two components are genuinely novel; everything else is integration of existing tools.

1. **M7, the Evidence Correlator.** No existing tool combines evidence across managed
   code, native code, artifacts, library identification and runtime observation into a
   single reasoned conclusion. This is the product.
2. **X1, the Detection Profile database.** Industry standards define what algorithms are
   *called*. Nobody has published what they *look like in compiled form*, especially for
   the quantum-vulnerable and post-quantum algorithms we care most about.

The rest of this document walks each module in turn.

---

## 4. Module M0 — Ingestion and Expansion

### Purpose

Turn whatever the user gave us into a flat list of individual files we can analyse,
while remembering where each one came from.

### Why it needs to be its own module

Real inputs are rarely a single file. A container image is a stack of compressed layers,
each containing a filesystem, containing application packages, containing archives,
containing binaries. A Java application is a `.jar` containing other `.jar` files
containing `.class` files. Firmware is a proprietary image format containing a
compressed filesystem containing executables.

Getting from "the customer uploaded a 2 GB container image" to "here are the 4,000
individual files inside it, and here is exactly where each one sits" is real work, and
everything downstream depends on it being correct.

### How it works

**Step 1 — Recursive expansion.** Unpack containers, archives and filesystems
repeatedly until we reach files that cannot be unpacked further. Depth limits and size
limits protect against malicious inputs designed to exhaust our resources
("zip bombs").

Supported input types include: container images (Docker/OCI), Linux packages
(`.deb`, `.rpm`, `.apk`), Java archives (`.jar`, `.war`, `.ear`, including
"fat jars" that bundle their dependencies), Android packages (`.apk`, `.aab`), iOS
packages (`.ipa`), .NET packages (`.nupkg`), Python packages (`.whl`), firmware images
(SquashFS, JFFS2, UBI, CramFS), disk images, and Windows installers.

**Step 2 — Packer detection and unpacking.** Some binaries are compressed to save space
(UPX is the common one). This is not obfuscation — it is compression, and it can be
reversed. We detect it and decompress before analysis, otherwise the analysis would be
looking at compressed garbage.

**Step 3 — Protector detection and policy.** This is different and important.
Commercial protectors (Themida, VMProtect, ConfuserEx) deliberately obfuscate a program
so it cannot be analysed. When we detect one, **we stop and report
"protected, not analysable."**

**Step 4 — Containment graph.** Every file gets a full provenance path, for example:

```
myimage:layer3/opt/app/service.jar!/BOOT-INF/lib/bcprov.jar!/org/.../AESEngine.class
```

This matters later: when the Java code says "I call a native function in
`libcrypto.so`", M7 needs to find *that specific file* in the same package to follow the
trail.

**Step 5 — Deduplication.** Identical files are analysed once and the result is reused
everywhere the file appears. On container images, where the same library appears in many
layers, this is the difference between minutes and hours.

### What we integrate vs. build

| Integrate | Build |
|---|---|
| `unblob` (firmware/container extraction), `libarchive`, `skopeo` (container images), Syft catalogers (package metadata), Detect It Easy (packer/protector identification), `upx` | Containment graph model, deduplication cache, protector policy engine |

### Limitations

- Encrypted archives cannot be opened without the password.
- Unusual or proprietary firmware formats may not extract; we report this rather than
  silently returning nothing.

---

## 5. Module M1 — Format Dispatcher

### Purpose

For each file M0 produced, determine what it is and decide which analysers should look
at it.

### How it works

We identify file types by reading their internal structure — the first few bytes and
header fields — not by file extension, which is unreliable and easily spoofed.

The dispatcher then emits a **work plan**: a list of which analysis modules should
process this file. Note again that this is a *list*, not a single choice.

### The part that needs care: routing exceptions

Several file types are misleading. Getting these wrong causes silent failures — the
scan completes, reports nothing, and nobody knows it was wrong. These are the ones that
matter:

| File | Naive assumption | Reality |
|---|---|---|
| GraalVM native-image | "It's Java, send to M2" | Java compiled ahead-of-time to a native binary. No bytecode exists. **Send to M3.** |
| .NET NativeAOT | "It's .NET, send to M2" | Same situation. **Send to M3.** |
| .NET mixed-mode / ReadyToRun | one or the other | Single file containing *both* managed and native code. **Split it and send both ways.** |
| Android OAT/ODEX | "It's Android, send to M2" | Compiled native code, not Android bytecode. **Send to M3.** |
| Java `.class` vs. Mach-O fat binary | — | Both begin with the same four bytes (`CA FE BA BE`). Must be disambiguated by reading further. |
| Go binary | generic native binary | Go embeds a function-name table even when stripped. Send to M3 **with the Go-specific name recovery step**, which dramatically improves results. |
| Rust binary | generic native binary | Send to M3 with symbol demangling and version-string extraction. |
| WebAssembly | "It's bytecode, send to M2" | Contains compiled C/C++/Rust. Behaves like a native binary. **Send to the M3 family.** |

### What we integrate vs. build

| Integrate | Build |
|---|---|
| `libmagic` (file typing), LIEF (parses ELF, PE, Mach-O, DEX, OAT through one interface) | The routing exception table above, and the work plan emitter |

---

## 6. Module M2 — Managed Code Analyzer

### Purpose

Analyse Java, .NET and Android bytecode — the "Layer 2" formats from Section 2, where
structure survives compilation.

### Why this module gets high-quality results

Bytecode keeps method names, class names and text strings. When a Java program calls
`Cipher.getInstance("AES/GCM/NoPadding")`, both the method name and the string are still
present in the compiled file. We can find them and, critically, prove they are
*connected*.

### How it works, step by step

**Step 1 — Deobfuscation pre-pass.** Some commercial obfuscators encrypt the text
strings in a program specifically to defeat this kind of analysis. For .NET there is a
mature open-source tool (`de4dot`) that actually *reverses* this for roughly twenty
commercial obfuscators. We run it first. For Java and Android the equivalent tools are
weaker, so there we flag the problem rather than solving it.

**Step 2 — Build a Code Property Graph.** We convert the bytecode into a graph
representation that captures the program's structure, control flow and data flow all at
once. This is done by an existing open-source platform (Joern), which saves us building
a program-analysis engine from scratch.

Importantly, this is built across the **whole package**, not one file at a time. If the
algorithm name is set in one class and used in another, a single-file analysis would
miss it.

**Step 3 — Metadata pass.** Every compiled class file contains an index of every string,
class and method it references. We read this index and compare it against our list of
known cryptographic names. This is nearly free and tells us "cryptography is mentioned
here" — the ingredients, not the recipe.

**Step 4 — Rule matching, two kinds.** Cryptographic APIs come in two shapes and we
need rules for both:

*Type instantiation* — the algorithm is the class name itself:
```java
new AESEngine()        // BouncyCastle
Aes.Create()           // .NET
new AesGcm(key)        // .NET
```
Here the answer is right there. No further analysis needed. This shape covers most of
.NET and all of the BouncyCastle library — missing it would lose a large fraction of
real-world coverage.

*Factory plus string* — the algorithm is a text parameter:
```java
Cipher.getInstance("AES/GCM/NoPadding")
```
Here `Cipher` is a generic factory. The answer is in the string, which requires the next
step.

**Step 5 — Data flow analysis.** We trace where the string came from, to prove it
actually reaches the cryptographic call. The graph platform provides the tracing engine;
we write the queries.

This handles the common real-world cases: the string is a literal; the string is
assembled from pieces; the string is stored in a variable first; the string comes from
another method in another file. Where two code paths supply *different* strings, we
report both possibilities rather than guessing.

**Step 6 — Object state tracking.** A subtlety worth explaining because it materially
affects output quality. Consider:

```java
KeyGenerator kg = KeyGenerator.getInstance("AES");   // algorithm
kg.init(256);                                        // key size
```

The algorithm and the key size come from two *different* method calls. Tracking only
strings would give us "AES" and a disconnected "256". We track the *object* across calls
so we can report **AES-256**.

This is not cosmetic. For quantum-risk classification, unresolved key sizes mean we
cannot compute a security level honestly.

**Step 7 — Reflection detection.** Some programs call cryptography indirectly, by
looking up a class by name at runtime. We cannot follow this statically. But we detect
the pattern and emit a **low-confidence finding** saying "cryptography is referenced here
but we could not resolve the details."

The alternative — saying nothing — reads as "no cryptography here," which is a false
negative dressed up as a clean scan.

**Step 8 — Native delegation detection.** Java and .NET can call out to native code.
These declarations are plainly visible in the bytecode. When we find one, we do not
treat it as a dead end. We emit a **task for M3**: "there is a native function called
`aesEncrypt` in `lib/arm64/libnative.so`, which is in this same package — go analyse
it."

This link between the managed and native analysers is one of the things no existing tool
does, and it is essential for Android applications, which very commonly do their
cryptography in bundled native libraries.

### What we integrate vs. build

| Integrate | Build |
|---|---|
| Joern (`jimple2cpg` for Java/Android), `dnlib` (.NET), `de4dot` (.NET deobfuscation), CBOMkit rule corpus as a starting point | Type-instantiation rule table, object-state tracking, reflection detector, native delegation detector, obfuscation flagging |

### Limitations

- Java/Android string encryption by commercial obfuscators is flagged, not solved.
- Algorithm names loaded from external configuration files are not visible.
- Code generated at runtime is not visible.

---

## 7. Module M3 — Native Binary Analyzer

### Purpose

Analyse compiled machine code — the hard case described in Section 2.

### Design principle

Because no single technique is reliable enough, M3 runs **seven layered tiers**. Each
tier produces its own evidence with its own confidence level. **No tier is treated as
authoritative on its own.** Cheap tiers run on everything; expensive tiers run only on
candidates the cheaper tiers flagged.

Every tier has a hard time limit. On timeout it reports "analysis incomplete" rather
than hanging or silently dropping the function. This matters — published research tools
in this space have been measured hanging for over an hour on single functions.

### Tier N0 — Normalise

Prepare the binary: resolve the processor architecture, fix memory addresses, strip
trivial anti-analysis stubs.

### Tier N1 — Disassemble and recover structure

Convert raw bytes into instructions, work out where functions begin and end, and build a
map of how control flows through each function and which functions call which.

**We do not build this ourselves.** We use Ghidra, the reverse-engineering platform
released by the NSA — free, open source, actively maintained, and supporting a very wide
range of processors. It solves the function-boundary and control-flow recovery problems
that would otherwise be months of work with a permanent maintenance burden.

For Go binaries we additionally run a Go-specific tool that recovers function names from
the metadata Go embeds even in stripped binaries.

Output includes a **disassembly confidence flag** so later tiers know when their input
may be unreliable.

Ghidra turns assembly into P-code.
angr turns assembly into VEX IR.
Rizin turns assembly into RzIL.

### Tier N2 — Interfaces and metadata

**This is the highest-precision signal available, so it runs first and always.**

We read the binary's own declarations:
- which external libraries it links against
- which functions it imports and exports by name (`EVP_EncryptInit`, `BCryptEncrypt`,
  `mbedtls_aes_setkey_enc`)
- operating-system cryptographic API usage (Windows CNG, Apple CommonCrypto)
- PKCS#11 and OpenSSL provider strings
- **hardware cryptographic instructions** — modern processors have dedicated AES and
  SHA instructions. Their presence is a strong signal, and notably one that constant-
  scanning tools are completely blind to, because hardware-accelerated code contains no
  lookup tables.

Precision is very high. Recall is poor: this all disappears when a binary is statically
linked and stripped, which is exactly why the following tiers exist.

### Tier N3 — Constant signatures

Cryptographic algorithms contain fixed numbers — lookup tables, initial values, curve
parameters. We scan the binary's data for them using YARA, the standard pattern-matching
engine.

**Known limitation, measured:** an academic benchmark tested a leading constant-scanning
tool against 48 algorithms. It found 20. When the constants were lightly obfuscated and
restored at runtime, it found **1**. We cap this tier's confidence accordingly and never
treat its silence as proof of absence.

### Tier N3b — Limb-aware bignum scanner

This is a custom addition and it addresses the algorithms we care about most.

Symmetric algorithms like AES store a fixed byte table that appears identically in every
program. Easy to search for. **Asymmetric algorithms — RSA, elliptic curves, and the new
post-quantum algorithms — store very large numbers, and different programs chop those
numbers into pieces differently:** different piece sizes, different orderings, and
sometimes a mathematically transformed version in which the original number never
appears at all.

A naive byte search finds these in roughly half of real implementations. Our scanner
generates every plausible storage layout from the mathematical definition and searches
for all of them.

This matters because RSA and elliptic curves are precisely the quantum-vulnerable
algorithms the whole exercise is about. Existing tools are weak here because they were
built for malware analysis, where symmetric ciphers dominate.

### Tier N4 — Code heuristics

Statistical properties: the ratio of bit-manipulation instructions, loop density, the
presence of large-number multiplication instruction sequences.

**Important safeguard:** this tier is suppressed on firmware and embedded targets.
Device-driver code that manipulates hardware registers has the same statistical profile
as cryptography, and this is a documented cause of severe false positives. On those
targets we turn it off rather than accept the noise.

This tier never names an algorithm. It only flags "this function looks cryptographic,"
which promotes it as a candidate for the expensive tiers.

### Tier N5 — Structural matching (planned for v2)

Match the *shape* of the computation against known cryptographic structures — Feistel
networks, substitution-permutation networks, Montgomery ladders, number-theoretic
transforms.

This is the only technique that can identify **unknown or proprietary** cryptography by
its structural class. That is valuable, but the published research also documents
specific failure modes we must guard against, including several algorithms
(CAST, ARIA, SM4) being reliably misidentified as AES. Because of that, this tier is
restricted to reporting an algorithm *family*, never a specific algorithm.

### Tier N6 — Behavioural emulation

The most powerful static technique available, and the one that survives compiler
optimisation best.

Rather than looking at what the code *looks like*, we simulate what it *does*. We feed
the function pre-defined inputs, simulate its execution, and record the pattern of
values it reads and writes. Two implementations of the same algorithm produce similar
patterns even when their compiled code looks nothing alike.

The technical innovation, taken from a 2025 academic paper with a verified reproducible
artifact, is that values are tracked as **ranges** rather than exact numbers. This lets
every part of the function be analysed exactly once, giving complete coverage at
manageable cost — earlier tools in this family had to re-run the code once per possible
path, which was too slow to be practical.

We build this on top of an existing open-source framework (`cwe_checker`, from
Fraunhofer) that already provides the range-tracking machinery on Ghidra's output. That
converts this from our largest build item into a bounded extension.

Realistic accuracy: about 83% on clean binaries, about 55% on deliberately obfuscated
ones. That is the published state of the art.


### Tier summary

| Tier | Precision | Recall | Cost | Survives stripping | Survives obfuscation | Can stand alone? |
|---|---|---|---|---|---|---|
| N2 Metadata | Very high | Low | Trivial | No | n/a | Yes |
| N3 Constants | High | Medium | Low | Yes | No | Yes |
| N3b Bignum | High | Medium | Low | Yes | Partly | Yes |
| N4 Heuristics | Low | High | Low | Yes | Partly | **No** |
| N5 Structural | Medium | Medium | High | Yes | Partly | Family only |
| N6 Emulation | High | Med-High | Very high | Yes | Degraded | Yes |

### What we integrate vs. build

| Integrate | Build |
|---|---|
| Ghidra (disassembly, structure recovery), LIEF, capa, YARA, `cwe_checker` (range-tracking framework), GoReSym, Ghidra BSim / BinDiff | Limb-aware bignum scanner, firmware suppression gate, cryptographic feature extraction and scoring on top of `cwe_checker`, structural signatures (v2), N7 gating rules |

---

## 8. Module M4 — Artifact and Configuration Scanner

### Purpose

Find cryptographic *material and configuration* — as distinct from cryptographic *code*.

### What it looks for

- X.509 certificates, including their signature algorithm and key size
- Key stores (`.jks`, `.p12`, `.pem`) and embedded private keys
- Cryptographic policy files — Java's disabled-algorithms list, OpenSSL configuration
- TLS version and cipher-suite configuration
- Application configuration that selects algorithms (Spring XML, Android network
  security config, `.properties` files)

### Why it is separate

This is not program analysis — it is file parsing. It is cheap, high-precision, and
frequently confused with binary analysis by tools that only do this and claim broader
coverage.

An expired certificate signed with SHA-1, or a configuration file enabling TLS 1.0, is a
genuine CBOM finding that no amount of code analysis would surface.

### What we integrate vs. build

Almost entirely integration. `cbomkit-theia` — an open-source tool under the Linux
Foundation — already covers certificates, keys, policy files and TLS configuration, and
explicitly does not do code scanning, making it a clean non-overlapping fit. We add
parsers for a few application-specific configuration formats.

---

## 9. Module M5 — Software Composition Analysis

### Purpose

Identify *which library and which version* is present, then infer what cryptography that
library provides.

### Why this is worth a module

This is what most shipping tools actually do. If we can determine "this binary contains
OpenSSL 3.0.2," we immediately know the set of algorithms that version implements.

It is cheap and reliable. Its weakness is equally clear: it tells us what is *available*,
not what is *used*. A binary can bundle OpenSSL and never call its AES functions. Closing
that gap is M3's and M6's job.

### The high-value part

M5's output is used by M7 to **constrain what M3 is allowed to conclude.**

Example: if M5 establishes that the binary contains a library version that implements
ARIA but not AES, and M3's structural tier reports an ambiguous "AES-like" result, M7
rejects the AES conclusion. This directly suppresses the prototype-bias failure mode
described in Tier N7, and it costs almost nothing.

It works in the other direction too: if a binary is fingerprinted as an OpenSSL version
released before post-quantum support existed, any post-quantum finding is rejected as a
false positive.

### What we integrate vs. build

Version fingerprinting is a database-maintenance problem, not an algorithmic one, and
existing projects maintain those databases with more resources than we have. We wrap
`cve-bin-tool` (448 component checkers), Syft, Blint and `cdxgen`. We build only the
library-version-to-algorithm mapping table, which is small and does not exist as a clean
dataset anywhere.

---
## 10. Module M6 — Dynamic Analysis Module
### M6.0 — Feasibility Gate

**Job:** decide whether dynamic analysis should be attempted at all.

This is the first component for a reason. Not every artifact can be run, and forcing it is
where teams waste months.

| Artifact | Can it run? | How crypto triggers | Decision |
|---|---|---|---|
| Container image | Yes — the image *is* the environment | its own entrypoint | **Attempt** |
| Server / daemon | Yes | TLS at startup, unprompted | **Attempt** |
| CLI tool | Yes | run with sample input | Attempt |
| Android APK | Yes, on emulator | install, launch, drive UI | Attempt |
| Bare `.so` / `.dll` | **No — nothing calls it** | — | **Skip** |
| Firmware image | **No — needs unknown hardware** | — | **Skip** |

**Why skipping libraries is correct, not lazy.** A shared library sitting on disk does
nothing. To make its cryptography run you would have to write a custom program that calls
it — a "harness" — and that is months of work per library.

Meanwhile, a library is precisely where *static* analysis is strongest: it exports its
cryptographic functions by name, so tier N2 reads them straight off. We would be spending
months to slightly improve our best case.

**Where the value actually is.** Roughly 60% of dynamic value sits in the top two rows —
containers and servers. TLS configuration happens at startup without prompting, so we
observe real cryptography within seconds of launch and need no input crafting at all.

On skip, we emit `dynamic_attempted: false` with the reason, so the correlator records
*why* rather than leaving a silent gap.

### M6.1 — Seeding Protocol

**Job:** receive the target list from M7's first pass.

Rather than watching everything, we watch specific things static analysis failed on:

```json
{"targets": [
  {"type":"java_method", "class":"com.app.Crypto", "method":"getCipher",
   "reason":"M2 suspected string encryption — need the runtime argument"},
  {"type":"java_reflection", "site":"com.app.Factory:142",
   "reason":"M2 found Class.forName with a computed name"},
  {"type":"native_symbol", "module":"libnative.so", "name":"aesEncrypt",
   "reason":"M2 native delegation — confirm what it does"},
  {"type":"config_dependent", "hint":"algorithm read from app.properties",
   "reason":"M4 found the config key, need the resolved value"}
]}
```

Every target is a static failure, by construction. This is what makes the module
non-duplicative in practice, not just in principle.

### M6.2 / M6.3 / M6.4 — Acquisition

Three paths depending on platform and target. All three are **forks of existing tools**,
not new development.

**M6.2 — Native interception via eBPF (Linux/containers).** We fork `gojue/ecapture`, a
production Go + eBPF tool. Two properties make it the right base:

- It handles **statically-linked OpenSSL** through configurable probe offsets. This is the
  hard case, and it is already solved.
- It has a **Go TLS module** — Go statically links everything, which defeats most hooking
  approaches.

It covers OpenSSL, GnuTLS, NSS, BoringSSL and GoTLS, auto-detects the system library, and
exposes an HTTP API for runtime reconfiguration.

eCapture is built to capture *plaintext traffic*; we need *algorithm metadata*. Same probe
points, different payload — so this is a fork, not a rewrite. **~1 week, versus ~6 weeks to
build eBPF probe infrastructure and static-linking offset resolution from scratch.**

**M6.3 — Cross-platform hooking via Frida (Windows/macOS/Android/iOS).** Frida is the
industry standard for runtime instrumentation. Existing crypto-interceptor scripts on
Frida CodeShare give us a starting point; our fork changes the output from console logs to
structured events and adds metadata extraction. **~1.5 weeks across three platforms.**

A useful bonus: Frida's backtrace facility tells us *which application function* made each
cryptographic call — call-site attribution that static analysis works hard for.

**M6.4 — Managed runtime agents (Java / .NET).** For JVM and .NET targets we use the
platform's own mechanism (a JVMTI agent, or the .NET profiler API) rather than Frida.
These hook `Cipher.getInstance`, `KeyGenerator.getInstance` and equivalents — which is
exactly what resolves M2's encrypted strings and reflection sites, since we simply read the
argument as it arrives.

### M6.7 — Fake TLS Peer

**Job:** be something for the target to talk to.

Small component, outsized effect. A server binary with no client will begin a TLS handshake
and stall — we see the setup call but never the negotiated result, losing the single most
valuable dynamic-exclusive finding.

A stub server that accepts connections and completes handshakes fixes this. **~1 week,
roughly doubles observation from server workloads.** Best return-per-day in the module.

### M6.8 — TLS Negotiation Capture

**Job:** record the actual negotiated parameters.

| What we hook | What we learn |
|---|---|
| `SSL_get_current_cipher` | the negotiated suite, e.g. `TLS_AES_256_GCM_SHA384` |
| `SSL_get_version` | the negotiated TLS version |
| `SSL_CTX_set_cipher_list` | the configured preference list |
| peer certificate fields | the peer's signature algorithm |

Called out as its own component because it is the clearest example of something static
analysis cannot obtain at any cost — the answer literally does not exist until two systems
talk to each other.

### M6.5 — Evidence Mapper

**Job:** turn raw observations into evidence records the correlator understands.

Mostly translation, with one substantive piece: **identity resolution.** Cryptographic
libraries refer to algorithms internally by numeric identifiers (NIDs). The library will
resolve them for us:

```
EVP_CIPHER_get_nid(cipher)  →  numeric ID
OBJ_nid2sn(nid)             →  "AES-256-GCM"
```

Same for curves and hashes. We are not inferring anything — the library is reporting its
own answer. In eBPF we cannot call these functions from kernel context, so we capture the
numeric ID and resolve it afterwards using a lookup table generated by the knowledge base.

### M6.9 / M6.10 — Usage Pruning and Coverage

**M6.9** performs the intersection described in §4.1 and applies the never-downgrades rule
from §5. Technically simple, commercially the most valuable thing here.

**M6.10** records how much of the program actually ran, so "not observed" is interpretable.

### M6.11 — Key Material Discovery (v2)

**Job:** find cryptographic keys in memory.

Worth understanding because the technique is *deterministic*, not a guess.

Block ciphers don't use the raw key directly — they expand it into a **key schedule**.
AES-128 expands a 16-byte key into exactly 176 bytes, by a fixed procedure.

So: take a snapshot of the program's memory. For each 16-byte window, compute what the key
schedule *would* be, and check whether the following 160 bytes match.

If they match, that is not a heuristic. We have found an AES-128 key schedule and recovered
the key. The chance of a coincidental match across 160 bytes is negligible.

The same idea finds RSA key material and elliptic-curve private keys. It produces inventory
entries about key *material* — hardcoded keys, embedded private keys — that no static
technique can surface.

**2–3 weeks, scheduled for v2.** Real value, just not first.

---

## The hook table — the actual asset

Everything above describes machinery. The machinery is the easy part. The **hook table** —
knowing which functions to watch and which argument holds the answer — is the real work
and the real asset.

### Priority ordering

For post-quantum migration, **asymmetric operations matter most** (RSA, elliptic curves,
Diffie-Hellman are completely broken by quantum computers; AES is only weakened). The
useful fact is that these funnel through a very small number of functions:

| What we hook | What it tells us |
|---|---|
| `EVP_PKEY_keygen`, `EVP_PKEY_CTX_new_id` | asymmetric key generation, and which type |
| `EC_KEY_new_by_curve_name` | the exact elliptic curve |
| `RSA_generate_key_ex` | RSA and its key size |
| `ECDH_compute_key`, `EVP_PKEY_derive` | key agreement actually performed |
| `EVP_DigestSign*`, `ECDSA_do_sign` | signing actually performed |
| `BCryptOpenAlgorithmProvider` (Windows) | the algorithm, as a literal string |
| `BCryptGenerateKeyPair` (Windows) | algorithm and key size |

**About fifteen hooks cover essentially every quantum-vulnerable operation in mainstream
software**, with exact parameters, at certainty rather than 83% inference.

Symmetric algorithms and hashes are included too, but only for the *usage* signal — static
analysis already identifies them.

### Where it lives

The hook table is **generated by the knowledge base (X1)**, from the same algorithm
registry that produces the static detection rules.

This matters more than it sounds. If the hook table were maintained separately, then every
time a new algorithm was added someone would have to remember to update it in two places —
and eventually they wouldn't, and dynamic coverage would silently fall behind static.
One registry entry, all consumers updated.

---

## What we deliberately cut, and why

These appear in the research literature and in earlier drafts of this module. Each was
removed for a stated reason.

| Cut | Why |
|---|---|
| **Full instruction-trace analysis** (Aligot, CryptoHunt) | Records every executed instruction, extracts loops, matches against references. Costs 5–6× slowdown, produces gigabyte traces, takes tens of minutes to locate a single algorithm — and it finds algorithms whose reference implementations we already have, which the hook table catches for free in a week. Months of work for near-total overlap. |
| **Fuzzing harnesses for libraries** | Forcing bare `.so` files to execute their crypto. Months per library, to improve the case static analysis already handles best. |
| **Hardware tracing (Intel PT)** | Genuinely useful against protected binaries that detect and block hooking. But it needs specific hardware, kernel support, and complex decoding — and it reveals control flow, not data, so it locates cryptography without identifying it. Deferred to v3. |
| **Firmware emulation** | An unsolved research problem in its own right. We do not promise it. |
| **Generic algorithm identification** | Direct duplicate of static tiers N2, N3 and N6. |

**A cheap substitute, if we ever need a locator.** Measure the randomness (entropy) of data
going into and out of each function. Low-randomness in, high-randomness out, same size, is
the signature of encryption. It doesn't say *which* algorithm, but it says *where*, which
is enough to point the static tiers at a specific function. About a week, versus months for
full tracing.

---

## 10. How results reach the rest of the system

Dynamic findings use the same evidence schema as everything else, with these fields:

```
evidence_type      = "runtime-observed"
invoked            = observed | unobserved | unknown
parameters         = the values actually seen (key size, curve, suite, version)
confidence         = highest tier when invoked = observed
coverage           = { entry points run, duration, workload, function fraction }
dynamic_attempted  = true | false
skip_reason        = why, when not attempted
```

Two rules the correlator enforces:

1. **`runtime-observed` outranks every static evidence type**, including behavioural
   emulation. An observed execution with observed arguments beats any inference.
2. **`invoked: unobserved` never changes a static finding's confidence.** It is an
   annotation. This is the never-downgrades rule from §5, enforced in code rather than left
   to convention.

---

## 11. Build order

| Phase | Component | Build or integrate |
|---|---|---|
| 1 | Sandbox orchestrator + feasibility gate | Build |
| 2 | Fork eCapture, retarget extraction | **Integrate** |
| 3 | Hook table + identity map (in X1) | Build — the real asset |
| 4 | Fake TLS peer | Build (small) |
| 5 | Usage pruning + coverage recorder | Build |
| 6 | Fork Frida scripts, three platforms | **Integrate** |
| 7 | Managed runtime agents + value resolution | Build |
| v2 | Key material discovery, Android path | Build |
| v3 | Intel PT for protected binaries | Narrow case |

Two observations worth noting. The components that *sound* hardest — the interception machinery — are forks of existing production tools. The genuinely unavoidable cost is **phase 1, the sandbox and orchestration**, which is ordinary engineering rather than research. And the highest-value component, usage pruning, is one week of set arithmetic.

---

## 11. Module M7 — Evidence Correlator

**This is the core of the product. Everything before it is a supplier; everything after
it is formatting.**

### The problem it solves

By this point we have many independent findings about the same artifact, from different
modules, at different confidence levels, sometimes contradicting each other:

- M2: "Java code calls a native function named `aesEncrypt`"
- M3/N2: "`libnative.so` imports `EVP_EncryptInit`"
- M3/N3: "An AES lookup table is present at address 0x4A2100"
- M3/N6: "Function at 0x401a30 behaves like AES"
- M4: "A certificate is present, signed with RSA-2048"
- M5: "This binary contains OpenSSL 3.0.2"

A naive tool would emit six findings. The correct answer is a small number of
cryptographic assets, each supported by several pieces of corroborating evidence, each
with an honest confidence level.

### How it works

**Unified evidence record.** Every module writes findings in one schema:

```
{
  artifact_path, containment_chain,
  location (function / method / address),
  algorithm_hypothesis  or  family_hypothesis  or  null,
  parameters { key_size, curve, mode, padding, hash },
  evidence_type, producer_module, producer_tier,
  confidence, corroborating_evidence_ids[],
  reachability { status, confidence },
  invoked { observed | unobserved | unknown },
  known_limitations[],
  disassembly_confidence,
  analysis_completeness
}
```

The `evidence_type` field is what makes honest confidence possible. A finding from
"we traced a string literal to a cryptographic API call" and one from "we found a byte
pattern that resembles an AES table" are not the same kind of fact, and the schema
refuses to flatten them together.

**Correlation rules.** The reasoning M7 applies:

1. **Constrain hypotheses by library version.** M5's identification narrows what M3 is
   permitted to conclude, as described in Section 9.
2. **Escalate on corroboration.** A constant match and a behavioural match at the same
   address is stronger than either alone. Confidence rises; both pieces of evidence are
   retained.
3. **Downgrade on contradiction.** Structural evidence suggesting AES, contradicted by
   library evidence, is demoted to family level and flagged for review.
4. **Resolve cross-module references.** M2's native-delegation task is matched against
   the actual file in the containment tree, and M3 is dispatched against that specific
   function. This is the managed-to-native bridge and it is unique to our design.
5. **Collapse occurrences.** One algorithm used in fifty places is one asset with fifty
   occurrences, not fifty assets.
6. **Decompose composites.** `SHA256withRSA` becomes two linked components — SHA-256 and
   RSA — because the migration implications differ for each.
7. **Refuse to over-specify.** If the evidence supports only "an SPN-style block cipher
   with a 128-bit block," that is exactly what is emitted. This is enforced by the
   schema, not left to convention.

Rule 7 deserves emphasis for a non-technical reader. **A CBOM that confidently says
"AES" where the code actually contains ARIA is worse than one that says "unidentified
block cipher."** The first causes someone to mark a system as safe. The second causes
someone to look closer. Being usefully vague is a feature.

**Confidence scoring.** Derived from a transparent rule table — evidence type, producing
tier, corroboration count, analysis completeness — deliberately not a machine-learning
model. For a compliance artifact, being able to explain *why* a finding has a given
confidence matters more than squeezing out marginal accuracy.

### Build status

Entirely custom. Nothing comparable exists in open source or commercially. This is where
our engineering effort concentrates and where the product's defensibility sits.

---

## 12. Module M8 — PQC Classifier and Output

### Purpose

Turn correlated findings into a standards-compliant CBOM with quantum-risk
classification.

### Quantum risk classification

Each identified algorithm is assigned a NIST quantum security level:

| Algorithm class | Level | Meaning |
|---|---|---|
| RSA, Diffie-Hellman, DSA, ECDSA, ECDH, X25519, Ed25519 | **0** | Completely broken by a quantum computer. Migration required. |
| MD5, SHA-1 | **0** | Already broken classically. |
| AES-128, SHA-256 | 1–2 | Weakened, not broken. Larger parameters suffice. |
| AES-256, SHA-384/512 | 4–5 | Considered quantum-resistant. |
| ML-KEM, ML-DSA, SLH-DSA | 1–5 by parameter set | The post-quantum replacements. Their presence is *migration progress*. |

**Design rule:** when we could not resolve the parameters, **we leave the field empty
rather than guessing.** A wrong quantum level in a compliance inventory is worse than an
acknowledged gap.

### Migration advice

Each quantum-vulnerable finding is paired with its NIST-standardised replacement:
key exchange to ML-KEM (FIPS 203), signatures to ML-DSA (FIPS 204) or SLH-DSA
(FIPS 205), with priority weighting for "harvest now, decrypt later" exposure — data
encrypted today that an adversary could record now and decrypt once quantum computers
arrive.

### Output format

CycloneDX, the OWASP and Ecma standard. Version 1.7 is current and 1.6 is still widely
consumed, so we emit both, plus internal JSON for our own platform.

**Important design decision:** CycloneDX 1.7 deprecated and restructured several
cryptography fields that existed in 1.6. Rather than tying our internal data model to
any one version, we keep it independent and put a thin, replaceable adapter at the
output boundary. Future format changes then cost us one adapter, not a redesign.

---

## 13. Module X1 — Knowledge Base and Signature Compiler

### The question this answers

Every detection tier needs to know what cryptography *looks like* in compiled form.
Where does that knowledge come from, and how is it maintained?

### What already exists — and what we deliberately do not rebuild

The CycloneDX project publishes a **Cryptography Registry** (added October 2025):
canonical algorithm names, algorithm families, synonym resolution (so `3DES`, `DESde`
and `Triple-DES` resolve to one entry), and a standardised list of elliptic curves.
Underneath it, an academic project (`std-curves`) publishes the mathematical parameters
of every standard curve in machine-readable form.

**We consume both as upstream data.** Building a competing registry would waste effort
and, worse, make our output less interoperable with every other CBOM tool.

### What does not exist — and is our contribution

Those registries answer *"what is this algorithm called and what are its mathematical
parameters."* They do not answer *"what byte patterns, function names and code shapes
appear in a compiled binary when this algorithm is present."*

That mapping — **canonical identity to compiled-binary evidence** — has never been
published, because the registries were built by standards people for naming consistency,
not by binary-analysis people for detection.

### How it works

We author a small file of **detection profiles**, one per algorithm, referencing the
standard registry rather than redefining it:

```yaml
- registry_ref: curve25519          # canonical ID from CycloneDX registry
  # mathematical parameters pulled from std-curves — not retyped here
  detection:
    symbols:  [X25519, crypto_scalarmult_curve25519, curve25519_donna]
    small_constants: [121665]        # detection-specific, not in the registry
    representations: [le64x4, le32x8, radix51, radix25_5, montgomery]
    structural: [montgomery_ladder, constant_time_cswap]
```

A build-time **compiler** then reads these profiles and generates every downstream
artifact automatically:

- YARA rules for the constant scanner (N3)
- byte layouts for the bignum scanner (N3b)
- symbol name lists and encoded identifier patterns for the metadata tier (N2)
- structural signatures (N5)
- reference fingerprints for the emulator (N6)
- the library-to-algorithm mapping (M5) and quantum classification table (M8)

**One authoring action produces seven consistent artifacts.** Adding a newly standardised
algorithm becomes a fifteen-line entry rather than a rule-writing project across five
subsystems. Without this, the whole system silently goes stale the year after it ships.

### The technically interesting part

Constants are stored **as mathematics**, never as hand-typed bytes. Curve25519's field
prime is written `2^255 - 19`, not as a byte sequence. The compiler then generates every
way a real program might store that number in memory — different piece sizes, different
orderings, mathematically transformed variants, unusual encodings.

This is what makes the bignum scanner work across libraries that all implement the same
algorithm but store its constants completely differently. It is the difference between
detecting elliptic-curve cryptography in half of real binaries and detecting it in most
of them.

### Sourcing the data

Values are extracted programmatically from authoritative sources, never transcribed by
hand: curve parameters from `std-curves` and OpenSSL; post-quantum parameters from the
NIST FIPS documents and the reference implementations; algorithm identifiers from the
NIST and IANA registries; Diffie-Hellman groups from the relevant RFCs.

Verification is by round-trip: compile real cryptographic libraries, run the generated
rules against them, and require a hit. Anything missed reveals a storage variant the
compiler does not yet handle. **That miss list is our coverage metric and our backlog.**

---

## 14. Supporting services X2 and X3

### X2 — Budget Scheduler

Enforces time and memory limits per artifact and per function, sizes the candidate set
for the expensive tiers, and guarantees that a timeout produces an explicit
"analysis incomplete" record rather than silence.

This is not optional infrastructure. Published research tools in this field have been
measured taking over an hour on a single function and generating graphs with millions of
nodes. Without hard limits, one pathological input stalls a customer's entire scan.

### X3 — Evaluation Harness

A fixed test corpus and measurement system. Without it we cannot distinguish a working
detector from a broken one.

The corpus varies every dimension that matters: multiple cryptographic libraries,
multiple compilers, all optimisation levels, stripped and unstripped, obfuscated
variants, deliberately obfuscated constants, and Kotlin-compiled fixtures (Kotlin's
compiler inserts extra instructions that can degrade Java-tuned analysis).

**Reporting rule:** accuracy is reported broken down — exact-match rate, unique-match
rate, and family-level versus specific-algorithm accuracy, separately. A single
aggregate number hides the prototype-bias failure mode, where a tool looks accurate
overall while systematically confusing similar ciphers.

---

## 15. What we build vs. what we integrate

### Integrated (existing, proven, maintained)

| Area | Tools |
|---|---|
| Extraction | unblob, libarchive, skopeo, Syft, Detect It Easy, UPX |
| File parsing | LIEF, libmagic |
| Managed code | Joern, dnlib, de4dot, SootUp |
| Disassembly | **Ghidra** (+ PyGhidra), angr, rizin, GoReSym |
| Pattern matching | YARA, capa |
| Program analysis | **cwe_checker** (range-tracking framework) |
| Similarity | Ghidra BSim, BinDiff |
| Artifacts | cbomkit-theia |
| Composition analysis | cve-bin-tool, Syft, Blint, cdxgen |
| Dynamic | Frida, eBPF, Intel PT, QEMU, AFL++ |
| Output | cyclonedx libraries |
| Standards data | CycloneDX Cryptography Registry, std-curves, NIST FIPS |

### Built by us

| Component | Size | Why unavoidable |
|---|---|---|
| **M7 Evidence Correlator** | Large | Nothing comparable exists. The product. |
| **X1 Detection Profiles + Compiler** | Medium | The identity-to-binary-evidence mapping is unpublished. |
| **N6 crypto layer on `cwe_checker`** | Medium | Framework exists; cryptographic feature extraction and scoring do not. |
| **N3b Limb-aware bignum scanner** | Medium | No existing tool handles multi-representation large integers. |
| **M2 rules, object tracking, delegation detection** | Medium | Graph platform provides the engine; the cryptographic logic is ours. |
| **M0 containment graph and dedup** | Medium | Cross-layer provenance is specific to our design. |
| **M6 seeding protocol** | Medium | Requires both static and dynamic halves in one system. |
| **M1 routing exception table** | Small | Small code, high silent-failure risk if wrong. |
| **M5 library-to-algorithm mapping** | Small | Powers the highest-value correlation rule. |
| **M8 quantum mapping and adapters** | Small | Straightforward but format-churn sensitive. |

**Strategic read:** roughly 70% of the system is integration of mature open-source
tools. Our engineering concentrates on the correlation layer and the detection knowledge
base — the two things that do not exist anywhere and that determine output quality.

---

## 16. Honest limitations

These should be stated to customers rather than discovered by them.

**Accuracy ceiling on native binaries.** Approximately 83% on clean binaries, 55% on
deliberately obfuscated ones. This is the published state of the art, not a shortfall we
can engineer away. It is why the confidence model exists.

**Cannot analyse VM-protected binaries.** Themida, VMProtect and similar. We detect and
report them as unanalysable.

**Cannot see code that is not in the file.** Runtime-generated, runtime-decrypted or
downloaded code. Only dynamic analysis reaches these.

**Cannot characterise remote cryptography.** Calls to an HSM, TPM or cloud KMS are
detectable as calls; the operation itself happens elsewhere.

**Java and Android string encryption is flagged, not solved.** .NET is handled by an
existing deobfuscator.

**Firmware and unusual architectures are v2 scope.** x86 and ARM are supported first.

**Static reachability is not proof of execution.** We can show a cryptographic function
is reachable from the program's entry point. Only dynamic analysis proves it runs.

**Library identification is not usage.** M5 tells us what is available, not what is
invoked. M3 and M6 close that gap partially, not completely.

---

## 17. Delivery plan

### Version 1 scope

**Included:** M0, M1, M2 (Java and .NET), M3 tiers N0 through N3b plus N6, M4, M5, M7,
M8, and the supporting services X1, X2, X3.

**Deferred to v2:** M3 tiers N5 and N7, module M6 (dynamic analysis), and the Android
DEX front-end.

**Rationale:** the value is concentrated in M7's correlation and X1's detection
profiles. This scope delivers something ahead of every open-source tool available today
without committing v1 to the two largest research-grade builds.

### First three engineering tasks

1. **Build the evaluation corpus.** Five cryptographic libraries, two compilers, four
   optimisation levels, stripped and unstripped, plus obfuscated variants. Unglamorous
   and everything else depends on it.
2. **Validate two integration bets.** One day each: Joern against a BouncyCastle-using
   Java application, and `cwe_checker` against a stripped OpenSSL build. Confirm or kill
   these before designing around them.
3. **Write ten detection profiles and the compiler.** Curve25519, secp256r1, RSA,
   Diffie-Hellman group 14, ML-KEM-768, ML-DSA-65 as the starter set. Verify against the
   corpus. Every miss identifies a storage variant to support — that list becomes the
   coverage backlog.

### An engineering note worth holding to

The temptation during development will be to make the detectors smarter — push N6 from
83% to 87%, add a better machine-learning model. That is the crowded, low-return
direction with many well-funded competitors.

**The uncrowded direction is making the correlation and confidence reasoning genuinely
trustworthy.** A CBOM entry that says "block cipher, SPN family, parameters unresolved,
static analysis only, inlining suspected" is more valuable to a migration programme than
one that confidently says "AES" and is wrong one time in five.

---

## 18. Glossary

**Binary** — a compiled program, as shipped. Machine code, not human-readable source.

**Bytecode** — an intermediate compiled form used by Java, .NET and Android. Compiled,
but retains structure and names.

**CBOM** — Cryptography Bill of Materials. A structured inventory of cryptographic
assets.

**CycloneDX** — the OWASP/Ecma standard format for SBOMs and CBOMs.

**Control flow graph** — a map of the possible execution paths through a function.

**Data flow analysis** — tracing where a value comes from and where it goes.

**Disassembly** — converting machine code back into readable instructions.

**ELF / PE / Mach-O** — the executable file formats for Linux, Windows and macOS.

**Emulation** — simulating a program's execution without actually running it.

**Ghidra** — the NSA's open-source reverse-engineering platform.

**HNDL (Harvest Now, Decrypt Later)** — an adversary recording encrypted traffic today
to decrypt once quantum computers exist. Why migration is urgent for long-lived secrets.

**Managed code** — code that runs on a virtual machine (Java, .NET) rather than directly
on the processor.

**ML-KEM / ML-DSA / SLH-DSA** — the NIST-standardised post-quantum algorithms
(FIPS 203, 204, 205).

**Obfuscation** — deliberately transforming code to make it hard to analyse.

**PQC** — Post-Quantum Cryptography.

**Quantum-vulnerable** — an algorithm broken by a quantum computer. In practice: RSA,
Diffie-Hellman, DSA, ECDSA, ECDH.

**S-box** — a lookup table used in symmetric ciphers. A common detection signature.

**SBOM** — Software Bill of Materials. Lists software components; a CBOM is the
cryptography-specific equivalent.

**Static analysis** — examining a program without running it.

**Dynamic analysis** — examining a program by running it.

**Stripped** — a binary with its function names removed.

**Symbol** — a name attached to a function or variable in a binary.

**YARA** — the standard pattern-matching engine for scanning files for byte patterns.
