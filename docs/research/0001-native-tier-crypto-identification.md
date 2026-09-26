# Dossier 0001 — Native-tier crypto identification: prior art

**Date:** 2026-09-25. **Status:** complete, amendments pending owner decision.
**Gates:** `docs/plans/native-tiers-n1-n4-n5-n6.md` — all four phases.
**Method:** literature search plus direct verification of licence files and package
metadata. Every licence below was read from the project's own `LICENSE` file or package
metadata, not inferred.

## Summary of what changed

The plan survives, but four of its load-bearing assumptions do not:

| Plan said | Research found |
|---|---|
| N4b = static linear sweep, bit-manipulation ratio | The canonical threshold (55%) is from a **dynamic instruction trace**, not a static count. It does not transfer unmeasured. |
| N6 built on `cwe_checker` | The range-tracking result is **BinCrypto** (OOPSLA 2025), not `cwe_checker`. Its code is **CC-BY-NC-SA-4.0 — non-commercial**. Unusable as a dependency. |
| N5 gate: CAST/ARIA/SM4 must not be called AES | Published evidence says structural matching already gets this right — they classify as *Feistel*. The **real** published FP is the **AES key schedule matching Feistel**, and stream ciphers matching everything. |
| The deep stack is how you find modern crypto | For **PQC (ML-KEM/ML-DSA)** an NTT-constant-table fingerprint achieves **128/128 recall, zero FP** with no disassembly at all — and X1 **already ships this** (see the correction under "PQC via NTT constants"). The deep tiers are not how modern crypto gets found here. |

## N4b — code heuristics

### Prior art

**Gröbert, Willems & Holz, "Automated Identification of Cryptographic Primitives in Binary
Programs", RAID 2011.** The origin of the bit-manipulation-ratio heuristic the
architecture doc describes. Two things about it matter and neither is in our plan:

- The heuristics run over a **fine-grained dynamic instruction trace** produced by dynamic
  binary instrumentation — not over statically disassembled sections. The stated criteria
  are loop detection plus a ratio of **at least 55% bitwise-arithmetic instructions**.
- 55% is therefore a proportion of *instructions actually executed inside a detected
  loop*, which is a far more concentrated population than *instructions decoded in a
  `.text` section*. A static linear sweep counts prologue, epilogue, error paths, string
  handling and inlined library code that a trace never reaches. **Porting 55% to a static
  counter is not porting the heuristic; it is inventing a new one with a borrowed number.**
- Reference implementation: `felixgr/kerckhoffs` (the thesis tooling). No licence declared
  in the repository — **cannot be vendored or copied from**; it is readable as
  documentation of method only.

**Meijer, Moonsamy & Wetzels, "Where's Crypto?", USENIX Security 2021** — on this class of
heuristic, verbatim:

> "The drawback of this approach is that it lacks granular taxonomical identification
> capabilities as well as being highly prone to false positives, especially on embedded
> systems where heavy bitwise arithmetic is typically present as part of memory-mapped
> register operations required for peripheral interaction."

This is independent published confirmation of exactly the failure mode the architecture
doc names, from the strongest competing technique. It is the citation for why N4a gates
N4b, and it should be quoted in the ADR rather than paraphrased.

### What we adopt

The heuristic's *shape* — loop detection plus bitwise density plus wide-multiply sequences
— is sound and cheap. Capstone linear sweep remains the right vehicle.

### What we change

1. **Compute the ratio per detected loop body, not per region or per section.** This is
   the closest static analogue to the population the 55% was measured over, and it is what
   makes the number arguable rather than arbitrary.
2. **Do not ship 55% as a constant until it is re-measured on our corpus.** Record it as
   *the literature's dynamic-trace value*, and derive our own static threshold from the
   corpus with the derivation written down. An unexplained `0.55` in the source is
   precisely the vibe-coding this dossier exists to prevent.
3. **The kill criterion in the plan stands and gets sharper.** Measure the flagged-code
   fraction on a Type-0 general-purpose binary (see N4a). The plan's ~25% ceiling is a
   reasonable prior; the Where's Crypto quote is the reason it must be enforced.

### Licence verification

**Capstone — cleared.** BSD licence (`License :: OSI Approved :: BSD License`), version
5.0.9 current, wheels published for `win_amd64`, manylinux, musllinux and macOS. Verified
available to this environment (Python 3.12, Windows AMD64). Commercial use unrestricted;
redistribution must carry `LICENSE.TXT`.

## N4a — the firmware/embedded classifier

### Prior art

**Helmke, Padilla & Aschenbruck, "Mens Sana In Corpore Sano: Sound Firmware Corpora for
Vulnerability Research", NDSS 2025** (Fraunhofer FKIE) gives a published four-type
taxonomy, which is better than one we invent:

- **Type-0** — conventional desktop/server (Windows, Linux, macOS): general-purpose
  kernel, rich userland, high modularity.
- **Type-I** — retrofitted general-purpose: stripped kernel plus a slim userland
  (BusyBox), Android/iOS/Windows IoT; ARM and MIPS common. Routers live here.
- **Type-II** — special-purpose embedded (VxWorks and similar).
- **Type-III** — bare-metal: monolithic executable, no kernel/userspace separation, single
  loop, direct hardware access; Contiki-NG, Mbed OS.

The useful observation for us is that the taxonomy's boundary and the *crypto false
positive* boundary are the same boundary. Memory-mapped register manipulation — the thing
that looks statistically like crypto — is characteristic of Type-II/III. Type-0 and
Type-I both have a dynamic loader, libc and a real userland.

Corroborating signal from the firmware-analysis literature: microcontroller firmware is
usually statically linked, which makes GOT and related sections uncommon — i.e. absence of
`.dynamic`/GOT is a genuine discriminator and not just our guess.

### What we adopt

- **Adopt the Type-0/I/II/III taxonomy verbatim** as the classifier's output vocabulary,
  cited. It is more useful than a general-purpose/embedded boolean because Type-I is the
  ambiguous case that actually matters (an OpenWRT router binary is ARM, stripped, and
  *still* has libc and a dynamic loader), and naming it keeps us from collapsing it in the
  wrong direction.
- **Suppress N4b on Type-II and Type-III. Run it on Type-0 and Type-I.**
- The plan's signal list (ELF machine type, absent dynamic loader segment, static linking,
  missing libc imports, `.text`-dominated layout with no `.dynamic`, `containment_chain`
  provenance) is consistent with the literature and needs no change beyond mapping each
  signal to which type boundary it discriminates.

### Caveat

The NDSS paper is a *corpus-soundness* paper. It defines the types descriptively and does
not publish an automated classifier or a measured error rate for assigning them. So the
taxonomy is borrowed; the classifier and its accuracy are ours to build and measure. The
plan's acceptance gate — every corpus artifact classified and hand-checked into a truth
table, ambiguity resolving to embedded — is therefore still exactly right, and is now the
*only* source of accuracy evidence. Keep it.

## N5 — structural matching

### Prior art

**Where's Crypto? (USENIX Security 2021)** is the state of the art and is close to being
N5 as specified: DFG isomorphism plus symbolic execution, with a DSL for structural
signatures, Ullmann subgraph isomorphism, and explicit support for *unknown* primitives.
Open-source, as an **IDA plug-in** (`wheres-crypto/wheres-crypto`).

Published results on OpenWRT binaries, which are directly relevant to our acceptance gate:

| | dropbear (145 KB) | libcrypto.so.1.1 (1,735 KB) | libmbedcrypto (197 KB) | libnettle (237 KB) |
|---|---|---|---|---|
| analysis time | 6m44s | **39m47s** | 6m56s | 11m32s |

Hardware: AMD Ryzen 3600, 16 GB RAM.

**The plan's N5 gate is confirmed by this paper, but the plan named the wrong failure.**
Where's Crypto matched `CAST_ecb_encrypt`, `SM4_encrypt`, `SEED_encrypt`,
`Camellia_EncryptBlock`, `BF_encrypt` and `DES_encrypt2` all to the **Feistel** signature —
which is correct, because they *are* Feistel ciphers. Structural matching does not
mistake them for AES; signature- and heuristic-based matching does. The real published
failure modes are:

- **False positive: the AES key schedule matches the Feistel signature.** The authors'
  own framing — "the taxonomical tree of cryptographic primitives is not necessarily
  clear-cut. Rather, a degree of 'fuzziness' exists among different classes."
- **False positive: RC4 and ChaCha (stream ciphers) match.** The authors state the general
  case plainly: "the defining property of stream ciphers is two data streams being XOR-ed
  together. Obviously, identifying instances of XOR results in an overwhelming number of
  false positives." **A stream-cipher structural signature is a known dead end — do not
  write one.**
- **False negatives:** RC2 (uses addition-with-carry where the Feistel signature requires
  XOR), SHA512 and Twofish.
- **Dependency on function-boundary recovery is real and load-bearing:** several results
  are footnoted "misclassified by IDA as an integer array; manual cast to function
  required." This is direct evidence for the plan's ordering — N1 genuinely must precede
  N5, it is not a bureaucratic dependency.
- The authors accept their FP rate on the grounds that "our solution is intended to assist
  a human analyst." **Our product has no human analyst in the loop.** Anything we adopt
  from this line of work needs a stricter reporting posture than the paper's own, and the
  correlator cross-check against X1 that the plan already specifies is the substitute for
  the analyst.

### Amendments to the N5 gate

- Replace "CAST/ARIA/SM4 must not produce an AES claim" with: **CAST, SM4, SEED and
  Camellia must each produce a Feistel *family* claim; the AES key schedule must not be
  reported as a cipher; RC2, SHA512 and Twofish are expected misses and their absence is
  not a failure.** These are reproductions of published results, which makes the gate a
  real regression test rather than a demo.
- **No stream-cipher signature.** Cite the quote above.
- Budget realism: ~40 minutes for a 1.7 MB libcrypto on mid-range hardware, single
  artifact. This is not a default-path technique at any scale, which the plan already
  says; the number makes it concrete against the Phase 7 scorecard.

## N6 — behavioural emulation

### The paper the plan meant

**Hu et al., "Binary Cryptographic Function Identification via Similarity Analysis with
Path-Insensitive Emulation", PACMPL / OOPSLA 2025** — the tool is **BinCrypto**. This is
the range-tracking result: emulated values are represented as **intervals**, emulation is
**path-insensitive**, so every basic block is analysed exactly once, giving complete block
coverage at bounded cost. Reported **average accuracy 83.2% — roughly twice Where's
Crypto**, with statically-linked, cross-library, obfuscated and malware cases handled.

**This is not `cwe_checker`.** `cwe_checker` (fkie-cad, Fraunhofer FKIE) is a real
Ghidra-backed abstract-interpretation framework and is LGPL-3.0, but it is a
*vulnerability-pattern* checker; it is not the source of the range-tracking crypto result
and is not BinCrypto's foundation. The plan's attribution was wrong and should be struck.

### Licence verification — this is a blocker

| Artifact | Licence | Verdict |
|---|---|---|
| BinCrypto source (`yikunh/BinCrypto`, `LICENSE.txt`) | **CC-BY-NC-SA-4.0** | **Non-commercial. Cannot be used, vendored, linked or derived from in this product.** ShareAlike would be a second problem even if NC were not. |
| BinCrypto artifact (Zenodo 14943895) | CC-BY-4.0 on the record | The Zenodo record's blanket metadata; the repository's own `LICENSE.txt` is the NC one and is the file that governs the code. |
| `cwe_checker` | LGPL-3.0 (Fraunhofer FKIE) | Usable, but irrelevant — it is not the technique. |

The *technique* is published and free to reimplement; the *implementation* is off limits.
That converts N6 from "integrate an external framework" into "reimplement an OOPSLA paper
from scratch", which is a materially larger and riskier piece of work than the plan
priced.

### Other practical facts

- BinCrypto's preprocessing needs **IDA Pro 7.7** (the automation scripts for it were not
  released) or Ghidra. Evaluated on **x64 only**.
- Stated costs: "may take several hours to analyze complex binaries"; full `libcrypto`
  exceeds an hour; **obfuscated variants need 300+ GB memory**. A reproduction gate on
  this artifact is not a small task and needs its own hardware decision before it is
  scheduled.

### Recommendation

**Downgrade N6 from "planned last phase" to "watch item."** The plan's acceptance gate —
reproduce the artifact before integration — is still correct and is now the *whole* of the
phase, because there is nothing to integrate afterwards. Keep the gate, drop the
integration, revisit if the authors relicense or a permissive reimplementation appears.

## The finding that is not in the plan at all — PQC via NTT constants

**"Static Detection of Post-Quantum Cryptographic Algorithms in Stripped Binaries for
Digital Forensic Examination and Migration Assurance"** (arXiv 2608.25122, Aug 2026),
tool: **Kestrel**. It identifies **ML-KEM and ML-DSA** in stripped binaries by
fingerprinting *the number-theoretic transform constant tables the arithmetic depends on*,
using normalisation and multiset matching, with an analytically derived false-positive
probability.

Reported: **recall 128/128, zero false positives**, across four implementation lineages and
all build transformations **including compiler obfuscation**. Applied to 6,224 production
Linux binaries it found twelve previously uncatalogued programs containing ML-KEM,
including OpenSSH.

Why this matters here:

- It is a **data-signature technique** — the same shape as our existing X1 knowledge base,
  which already generates identity, curve and DES constant tables. It belongs in X1/N3.
  It needs **no disassembly, no CFG, no emulation** — none of N1, N4, N5 or N6.
- It reaches near-perfect precision on exactly the algorithm class a CBOM product is being
  bought for, at a small fraction of the cost of the deep stack.
- No released artifact is indicated, but the method is fully specified from public scheme
  parameters, so the tables are derivable the way X1 already derives its others.
- Context for the priority call: **Executive Order 14412 (2026-06-22)** directs CISA and
  NIST to publish CBOM minimum elements within 270 days (≈ March 2027), and existing
  open tooling (IBM/PQCA `CBOMkit`, Sonar cryptography plugin, `CBOMkit-theia`) covers
  source and container images — **not native binaries**. PQC detection in stripped native
  binaries is the gap, and Kestrel describes how to close it cheaply.

**Correction, 2026-09-25 — this is already built.** `docs/x1-knowledge-base.md` records
the ML-KEM and ML-DSA NTT zeta tables as closed and shipped: derived by measuring real
binaries rather than reading reference source (which mattered — ML-KEM stores plain
residues and ML-DSA Montgomery ones, and neither matches the signed C declaration),
verified behaviourally against an independently written negacyclic multiply, detecting
across all 16 BoringSSL build configurations and an OpenSSL 3.5.8 fixture at ~2 ms on a
28 MiB archive.

So Kestrel is **independent corroboration of work already done here**, not an opportunity.
Its remaining delta is scale of validation — 6,224 production binaries and an analytic
false-positive bound, against our 16 configurations plus one fixture. Worth noting as a
possible validation exercise; not a capability gap. One real limitation stands on both
sides: the zeta table is byte-identical across a whole scheme, so it names `ml-kem` but
not the parameter set. Go `pclntab` does name it (`mlkem.NewDecapsulationKey768`) — see
dossier 0002.

## Open questions this dossier answers, and the ones it does not

Answered:

- *Is a family-level-only signal worth the build?* The Where's Crypto results show
  family-level structural matching working correctly across seven Feistel ciphers, which
  makes it real; its ~40-minute-per-library cost and analyst-in-the-loop FP posture make
  it a niche enrichment path, not a product core.
- *Is Ghidra the right N1?* Nothing found displaces it — no published throughput benchmark
  exists comparing `analyzeHeadless` against angr CFGFast or rizin, so the plan's
  "measure it ourselves" is the only available answer and should stay.

Still open for the owner:

- Whether PQC-via-NTT-constants (X1) preempts the native-tier work in priority order.
- Whether reimplementing BinCrypto from the paper is in appetite, given the licence
  finding. Default recommendation: no.
- Ghidra as a JVM runtime dependency vs. an offline enrichment step — unchanged by this
  research.

## Sources

- Gröbert, Willems, Holz — *Automated Identification of Cryptographic Primitives in Binary
  Programs*, RAID 2011. https://link.springer.com/chapter/10.1007/978-3-642-23644-0_3
- Reference implementation: https://github.com/felixgr/kerckhoffs (no declared licence)
- Meijer, Moonsamy, Wetzels — *Where's Crypto?*, USENIX Security 2021.
  https://www.usenix.org/system/files/sec21-meijer.pdf · preprint
  https://arxiv.org/abs/2009.04274 · tool https://github.com/wheres-crypto/wheres-crypto
- Lestringant, Guihéry, Fouque — *Automated Identification of Cryptographic Primitives in
  Binary Code with Data Flow Graph Isomorphism*, AsiaCCS 2015.
  https://dl.acm.org/doi/10.1145/2714576.2714639
- Hu et al. — *Binary Cryptographic Function Identification via Similarity Analysis with
  Path-Insensitive Emulation*, PACMPL/OOPSLA 2025.
  https://dl.acm.org/doi/abs/10.1145/3720415 · artifact
  https://zenodo.org/records/14943895 · code https://github.com/yikunh/BinCrypto
  (**CC-BY-NC-SA-4.0**)
- Helmke, Padilla, Aschenbruck — *Mens Sana In Corpore Sano: Sound Firmware Corpora for
  Vulnerability Research*, NDSS 2025.
  https://www.ndss-symposium.org/wp-content/uploads/2025-669-paper-1.pdf
- Junaid — *Static Detection of Post-Quantum Cryptographic Algorithms in Stripped
  Binaries* (Kestrel), arXiv 2608.25122, Aug 2026. https://arxiv.org/abs/2608.25122
- `cwe_checker` — https://github.com/fkie-cad/cwe_checker (LGPL-3.0)
- Capstone — https://github.com/capstone-engine/capstone · https://pypi.org/project/capstone/
  (BSD; 5.0.9; win_amd64 / manylinux / musllinux / macOS wheels)
- CBOMkit / PQCA — https://github.com/cbomkit/cbomkit · https://pqca.org/projects/cbomkit/
