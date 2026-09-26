# X1 knowledge base — phased expansion plan

**Status:** in progress — Phases 0-4 and 7 done, Phases 5-6 open. **Written:** 2026-09-09.
**Last updated:** 2026-09-24. The per-phase record, including what each phase
measured and what it overturned, is in "Progress log" below; this line only says
where the plan stands so nobody plans from a stale header.
**Task:** roadmap gap #3 — "The signature base is intentionally small" — and the
deferred signature *compiler* recorded in `docs/x1-knowledge-base.md` §"What's not
done yet".

Companion to `docs/plans/m6-end-to-end-execution.md`, same working-plan format: the
decisions are recorded up front so a later session can resume mid-phase without
re-deriving them.

## Measured starting point (2026-09-08, by introspection, not estimate)

| Layer | Now |
|---|---|
| X1 profiles | 26 |
| — native symbols | 55 (~2.1 per profile) |
| — OIDs | 25 |
| — big-integer constants | 29 across 16 profiles |
| — fixed byte markers | 7 |
| Library fingerprints | 10 (9 native + 1 maven), 3 capability cutovers |
| JVM / DEX / .NET call-site tables | 11 / 12 / 19 |
| CBOM normalization keys | 66 |
| CycloneDX vendored enums | 93 families, 246 curves (**names only**) |

**The gap this plan closes:** the output layer can *name* 66 algorithms; the native
detection layer can *find* 26. Worse, `crypto_registry.py` classifies 11
broken-asymmetric and 7 classically-weak algorithms for which **no profile exists** —
MD5, DES, 3DES, RC4, Blowfish are all nameable and none are detectable. A CBOM's
primary job is flagging exactly those.

## The decision

**Own schema, imported content, generated entries.** Not "adopt a registry" (registries
standardize *naming*; none of them detect anything) and not "hand-author a bigger
catalog" (hand-authoring is why it is thin). The knowledge base becomes a **compiled
artifact** with four input tiers, and hand-typing is designed out.

| Tier | What it supplies | Source | License |
|---|---|---|---|
| 1 Identity | names, OIDs, families, variant patterns, primitives | CycloneDX `cryptography-defs.json`; OpenSSL `objects.txt`; IANA TLS/JOSE/COSE; NIST CSOR | Apache-2.0 / public |
| 2 Parameters | curve p/a/b/G/n/h, ring moduli | `J08nY/std-curves` (`data` branch) | MIT |
| 3 Derivations | S-boxes, IVs, round constants, sigma words | `x1/derivations.py` extended, cross-checked against FIPS/RFC text and validated by ACVP + Wycheproof known-answer tests | ours + public/Apache-2.0 |
| 4 Fingerprints | native symbols, collisions, version cutovers | our corpus **plus** upstream export manifests (OpenSSL `util/*.num`, GnuTLS `.map`, NSS `.def`) and Debian `deb-symbols(5)` | ours + Apache-2.0 |

Tier 4 has no *single* upstream source: nothing standardizes "algorithm → symbols in a
stripped ELF". That is precisely why it must be *generated from ground truth* rather
than typed — and we already build the ground truth (`make corpus`: 5 libraries × 2
compilers × 4 optimisation levels, stripped and unstripped). Several independent
sources do exist for parts of the answer, and §"Source policy" below uses them to
cross-check the corpus rather than trusting any one of them.

## Source policy for the tiers we author ourselves (3 and 4)

Tiers 1 and 2 are transcriptions of an upstream file, and their correctness is the
upstream's problem plus a checksum. Tiers 3 and 4 are *our* claims, so a single source
is not enough: a mis-derived table or a mis-attributed symbol would ship as confidently
as a correct one, and neither the type system nor a round-trip test would notice.

**The rule: every Tier 3 and Tier 4 entry needs three things** — a normative
specification, an independent corroboration, and a behavioural check. An entry with
fewer ships marked `unverified`; an entry whose two sources *disagree* ships marked
`contested` and is never used to make a specific-algorithm claim.

### Tier 3 — constants: spec + independent recomputation + known-answer test

| Algorithm group | Normative spec | Independent corroboration | Behavioural check |
|---|---|---|---|
| SHA-1, SHA-2 | FIPS 180-4 | rederive IVs from fractional roots (`derivations.py`) | NIST ACVP / CAVP KATs |
| SHA-3, SHAKE | FIPS 202 | LFSR round-constant recomputation | ACVP |
| AES + modes | FIPS 197, SP 800-38A/D | S-box from GF(2⁸) inverse + affine map | ACVP, Wycheproof AES-GCM |
| MD5 | RFC 1321 | T-table from `floor(2³²·abs(sin i))` | RFC 1321 §A.5 test suite |
| DES / 3DES | FIPS 46-3, SP 800-67 | two independent transcriptions must agree byte-for-byte | CAVP legacy vectors |
| Blowfish / Twofish | Schneier's published specs | P-array/S-boxes from π hex digits | published vector sets |
| ChaCha20-Poly1305 | RFC 8439 | sigma as literal ASCII | RFC 8439 §2.8.2, Wycheproof |
| BLAKE2b/2s | RFC 7693 | IV = SHA-512/256 IV | RFC 7693 appendix |
| HMAC / PBKDF2 / HKDF | RFC 2104, RFC 8018, RFC 5869 | ipad/opad + label strings | RFC vectors, ACVP |
| Camellia / ARIA / SM4 / SM3 | RFC 3713 / RFC 5794 / RFC 8998 / ISO 10118-3 | second implementation's published tables | RFC vectors |
| Curve25519 / X448 / Ed25519 / Ed448 | RFC 7748, RFC 8032 | std-curves **and** RFC text must agree | RFC vectors, Wycheproof |
| MODP groups | RFC 3526 | closed-form π construction (already done for Group 16) | — |
| ML-KEM / ML-DSA / SLH-DSA | FIPS 203/204/205 | ζ=17 power tables recomputed; PQClean reference | ACVP PQC vectors, Wycheproof `mldsa_*` |

Two machine-readable vector sources carry the behavioural column:

- **NIST ACVP** — pre-generated vector sets for every NIST-approved algorithm, JSON, at
  `usnistgov/ACVP-Server/gen-val/json-files` (public-domain US-government work).
- **Project Wycheproof** (C2SP, **Apache-2.0**) — `testvectors_v1/`, JSON with schemas,
  including ML-DSA/ML-KEM sets. Attack-oriented, so it catches things a KAT does not.

Why this matters beyond correctness: a KAT proves the *constant we extracted* actually
drives *the algorithm we named it after*. Rederiving a table proves only internal
consistency — it cannot catch attributing SHA-512's IV to the wrong parameter set.

### Tier 4 — symbols: upstream manifest + distro evidence + our corpus

Three independent views of "what does this library export, and since when":

1. **Upstream export manifests**, where a project keeps one. Verified: OpenSSL's
   `util/libcrypto.num` / `util/libssl.num` list every exported symbol with an ordinal
   and the version it was introduced in (`asn1_d2i_read_bio 1 4_0_0 EXIST::FUNCTION:`),
   Apache-2.0, and readable **per release tag** — which makes version deltas a diff
   rather than a release-note reading. Caveat observed while checking: the `master`
   branch shows a renumbered `4_0_0` for every entry, so harvest from tags, not master.
   Expected equivalents to confirm during Phase 5: GnuTLS `libgnutls.map`, NSS `.def`
   files, libsodium's export list; mbedTLS/wolfSSL/Botan appear to have none, and fall
   back to headers.
2. **Distro symbols files** — `deb-symbols(5)` shipped in Debian/Ubuntu binary packages
   map each exported `symbol@version` to the *minimal package version that provided it*.
   That is `capability_cutovers` (3 hand-read entries today) as machine-readable data,
   for every packaged version, and it is independent of upstream's own bookkeeping.
3. **Our corpus harvest** — the only source that reflects what a *compiled, optimised,
   stripped* artifact actually contains, including static-link inlining and symbols
   upstream never documents.

**How they combine.** Sources 1 and 2 answer "does this symbol exist and since when";
source 3 answers "is it still visible in the binaries we must analyse". A symbol in 1/2
but absent from every corpus artifact at `-O2` stripped is recorded as
`documented_not_observed` — useful for unstripped targets, honest about the rest. A
symbol observed in the corpus but in no manifest is `observed_undocumented` (an internal
helper — often the *better* fingerprint, since it is version-specific).

Attribution to an algorithm is the part no source gives us, and stays rule-based per
library naming convention — but the rules are then validated against a held-out corpus
slice, and any symbol two profiles claim is excluded automatically by the existing
over-specification guard.

## Licensing constraint (binding)

`pyproject.toml` declares `license = "Proprietary"`. Therefore:

- **Permitted:** CycloneDX spec (Apache-2.0), OpenSSL objects.txt (Apache-2.0),
  std-curves (MIT), capa-rules (Apache-2.0), PQCA sonar-cryptography (Apache-2.0),
  IANA registries, NIST publications.
- **Excluded:** `Yara-Rules/rules` crypto_signatures.yar (**GPLv2**), Neo23x0
  `signature-base` (**DRL 1.1**, redistribution-restricted). Their crypto constants are
  independently derivable (Tier 3), so nothing of value is lost — but a contributor
  copying a rule from either would contaminate the product. Record this in
  `CONTRIBUTING` when Phase 0 lands.

## Invariants every phase must hold

- **No runtime fetching.** Snapshots are vendored; the package keeps zero import-time
  I/O (`cbom_binary_scanner/__init__.py`'s stated contract).
- **Provenance per entry.** `Profile.sources` is generator-populated — every constant
  traces to a snapshot file or a named derivation function.
- **Two verification gates.** Mathematical identity (curve on-curve checks, IV
  rederivation — `test_profiles.py`'s existing discipline) **and** corpus round-trip
  (does this constant actually appear in a real build?). An entry passing the first and
  failing the second ships marked `unverified`, never as if proven.
- **Generated files are checked in**, sorted deterministically, so diffs are reviewable
  and builds reproducible without network access.
- **Refuse to over-specify stays data-driven.** A symbol claimed by two profiles is
  excluded from attribution — that rule already exists; Phase 5 makes the collision set
  measured rather than curated.
- No `dict[str, Any]`; frozen dataclasses, tuples, enums — unchanged house style.

---

## Phase 0 — vendoring substrate and drift detection

**Goal:** a place for snapshots to live and a mechanism that notices when upstream moves.

- `vendor/<source>/<YYYY-MM-DD>/` holding the raw file, plus a `MANIFEST.toml`
  recording source URL, fetch date, SHA-256, upstream license and upstream version
  marker (CycloneDX's `lastUpdated`, OpenSSL's git tag).
- `scripts/vendor_fetch.py` — fetches and writes a snapshot; never called at runtime or
  during tests.
- CI job `snapshot-drift`: re-fetches, diffs against the pinned SHA-256, and **reports**
  (does not fail the build) so a registry update is visible without blocking work.

**Acceptance gate:** `pytest` passes with the network disabled; MANIFEST hashes verify
against the vendored bytes.
**Size:** small. **Risk:** none.

## Phase 1 — identity layer, and the minimal generator

**Goal:** replace the names-only vendoring with the full identity payload, and establish
the generate-don't-type pattern on the smallest useful workload.

- Vendor CycloneDX **`cryptography-defs.json`** (~180 families with `standard` refs,
  `variant[]` naming patterns and `primitive` types; ~400 curves with `oid`, `form`,
  `aliases`) — we currently carry only the enum lists out of the *schema* file, which is
  the poorest slice of it.
- Vendor OpenSSL **`crypto/objects/objects.txt`** — canonical OID ↔ short/long name.
- Vendor IANA TLS cipher suites + supported groups, JOSE and COSE algorithm registries
  (M4 and M6 both emit values with nothing to normalise against today).
- Record the NIST CSOR PQC OIDs (no bulk download exists; small set, now corroborated by
  RFC 9881/9882 rather than drafts).
- `scripts/generate_identity.py` emits a generated naming/OID module replacing the
  hand-built parts of `crypto_registry.py`'s 66-key table and `cyclonedx_registry_data.py`.

**Acceptance gate:** every one of the current 66 normalization keys still resolves
identically (a golden test over today's outputs), OID lookups strictly superset today's
25, and CycloneDX 1.7 output still validates.
**Size:** medium. **Risk:** low — additive, with a golden-output regression net.

## Phase 2 — curve parameters at scale (std-curves)

**Goal:** the biggest single multiplier for N3b, mechanically.

- Vendor `J08nY/std-curves` `data` branch (15 categories: nist, secg, brainpool, x962,
  bls, bn, gost, oakley, anssi, …). Each curve carries exactly what the bignum scanner
  looks for: `field.p`, `params.a/b`, `generator.x/y`, `order`, `cofactor`, plus `oid`
  and `form`.
- Generate curve profiles from it. Closes the documented **secp384r1 `b`-coefficient**
  gap as a side effect.
- CycloneDX's own curve registry derives from this same database, so Tier 1 and Tier 2
  agree by construction rather than by reconciliation.

**Acceptance gate:** every generated curve passes an on-curve check for its own
generator (`y² = x³ + ax + b mod p`, Weierstrass; the form-appropriate identity
otherwise) computed in the test, not taken from the file; the 8 existing curve profiles
regenerate byte-identically to their hand-authored constants.
**Size:** medium. **Risk:** low. Watch scan cost — several hundred moduli is a
throughput question for `bignum_scanner.py`, to be measured, not assumed.

## Phase 3 — derivation expansion: the weak and legacy set

**Goal:** make the algorithms a CBOM exists to flag actually detectable.

Extend `x1/derivations.py` rather than transcribing tables — cheaper *and* self-verifying:

| Algorithm | Constant, derived from |
|---|---|
| MD5 | T-table = `floor(2³² · abs(sin(i)))` |
| SHA-3 / SHAKE | round constants from the LFSR; rho offsets |
| BLAKE2b/2s | IV = SHA-512/256 IV |
| Blowfish | P-array and S-boxes = hex digits of π |
| DES / 3DES | S-boxes, PC-1/PC-2, E/P tables (FIPS 46-3 fixed tables) |
| RC4 | no constants — API/structural only; record honestly as such |
| AES-128/192 | share the S-box; distinguished by key schedule Rcon length |
| HMAC / PBKDF2 / HKDF | ipad/opad, label strings |
| ML-KEM / ML-DSA | full zeta tables = powers of ζ=17 mod q |

**Acceptance gate (three sources, per §"Source policy"):** (a) the constant is rederived
in-test from its stated construction and matches the profile bytes; (b) an independent
corroboration agrees — a second published table, or the spec text where the construction
is a fixed table rather than a formula; (c) a known-answer test from ACVP, Wycheproof or
the defining RFC passes against a reference implementation using that constant, proving
the bytes belong to the algorithm we named them after. Each new profile is also looked
for in the corpus, with a hit or a documented negative recorded. Anything short of all
three ships `unverified`; disagreement between (a) and (b) ships `contested` and may not
make a specific-algorithm claim.
**Size:** medium-large — the highest value-per-hour in the plan.
**Risk:** false positives. AES's S-box already appears in unrelated code; small tables
(DES PC-1) are weaker signals still. Mitigation: byte markers below a length threshold
emit *family-level* evidence only, never a specific-algorithm claim — the existing
type-level guard, applied by size.

## Phase 4 — the X1 compiler

**Goal:** the deferred piece: one authoring action → every downstream artifact.

Generalize Phase 1's script into `scripts/compile_x1.py`, producing from
snapshots + derivations + (Phase 5) harvest:

1. `x1/profiles.py` (generated)
2. N3 YARA rules (already generated from byte markers — bring under the compiler)
3. N2 symbol → `registry_ref` map, including the collision-exclusion set
4. OID → algorithm table
5. CBOM normalization keys
6. library → capability table
7. (later) N5 structural signatures

**Acceptance gate:** the compiler is idempotent (running it twice is a no-op diff), and
the checked-in generated files match a fresh compile in CI.
**Size:** medium. **Risk:** the usual generated-code trap — mitigated by checking output
in and diffing it in CI, so nobody has to run the generator to review a change.

## Phase 5 — corpus symbol harvest

**Goal:** fix the density problem (~2.1 symbols per profile, OpenSSL/PQClean-centric)
with measurement instead of typing.

Three independent views, combined per §"Source policy" — not the corpus alone:

- **Upstream manifests, per release tag.** OpenSSL `util/libcrypto.num` / `libssl.num`
  (symbol + ordinal + introducing version, Apache-2.0); GnuTLS `libgnutls.map`; NSS
  `.def` files; libsodium's export list. Harvest from tags, never `master` (the
  renumbering caveat in §"Source policy").
- **Distro symbols files** (`deb-symbols(5)`) from Debian/Ubuntu `libssl*`, `libgnutls*`,
  `libsodium*`, `libmbedcrypto*` packages — `symbol@version → minimal providing
  version`, which turns `capability_cutovers` into data instead of release-note reading.
- **Corpus harvest:** `nm -D --defined-only`, ELF `.dynsym`, PE exports and DWARF over
  every **unstripped** artifact, mapped to algorithms by per-library naming convention
  (`EVP_*`, `mbedtls_*`, `wc_*`, `PK11_*`, `crypto_*`, `gnutls_*`, `botan_*`), each
  candidate carrying build provenance (library, version, compiler, `-O` level).

Each symbol is then labelled by agreement: `confirmed` (manifest/distro **and** corpus),
`documented_not_observed` (manifest only — real, but invisible in stripped builds),
`observed_undocumented` (corpus only — often the *better* fingerprint, being
version-specific internal code).

**Acceptance gate:** for each corpus library, ≥1 `confirmed` symbol per algorithm the
library documents as supported, or an explicit recorded reason for the miss; every
emitted symbol carries its agreement label and the artifact or manifest it came from;
the attribution rules are validated against a held-out corpus slice rather than the one
they were written against.
**Size:** large. **Risk:** naming conventions are per-library heuristics. Mitigated by
provenance on every symbol (a wrong rule is traceable, not mysterious), by the held-out
validation slice, and by the existing two-profiles-claim-it exclusion.

## Phase 6 — selective external import (license-gated)

- **capa-rules** (Apache-2.0): ~20 crypto families under `data-manipulation/encryption`
  (AES, DES, RC4, RC6, Blowfish, Camellia, TEA/XTEA/XXTEA, Twofish, Speck, Skipjack,
  HC-128/256, Sosemanuk, Chaskey, RSA, elliptic-curve). Translate the constant and
  API features into profile fields; attribute in `sources`.
- **PQCA `sonar-cryptography`** (Apache-2.0): the de facto CBOM community rule base for
  Java/Python/Go API → algorithm. Compare against our JVM (11), DEX (12) and .NET (19)
  tables; import what applies. Also the natural place to source the missing modern .NET
  classes (`AesGcm`, `ChaChaPoly`, `RSACng`, `ECDsaCng`).
- Nothing GPL/DRL enters the tree (see Licensing constraint).

**Acceptance gate:** each imported entry names its upstream rule in `sources`; a
provenance test asserts no entry lacks attribution.
**Size:** medium. **Risk:** licence hygiene — reviewable because attribution is enforced
by test.

## Phase 7 — measurement (start it no later than Phase 2)

Growth in catalog size is not growth in recall, and this plan cannot claim otherwise
without the corpus scorecard from roadmap item #2: per-algorithm recall and precision,
false-negative categories, throughput and peak memory (Phase 2's several-hundred moduli
make throughput a live question), and regression trend between snapshots.

**Acceptance gate:** every phase from 2 onward reports its delta against the scorecard.
A phase that grows the catalog without moving recall is reported as such.

---

## Sequencing rationale

0 → 1 → 2 → 3 first: they are additive, independently verifiable, and cover the
compliance-critical gap. The compiler (4) lands *after* there is enough content to make
generation worth generalizing — compiling a thin catalog produces thin output. The
harvest (5) is the largest single job and depends on the compiler existing to receive
it. External import (6) is deliberately last: it is the only tier that adds someone
else's judgment to ours, and it is worth the most once our own baseline is measurable.

## Open questions for the owner

1. **Snapshot cadence** — re-vendor quarterly, or only when the drift job reports a
   change? (Plan assumes: on drift, reviewed by a person.)
2. **Generated `profiles.py`** — replace the hand-authored file outright at Phase 4, or
   keep hand-authored profiles alongside generated ones for a transition period? (Plan
   assumes: replace, since every current profile is reproducible from Tiers 1-3.)
3. **False-positive posture for small byte markers** — is family-level-only evidence for
   short tables the right trade, or should sub-threshold markers be excluded entirely?

## Progress log

- [x] **Phase 0 — vendoring substrate + drift job** (done 2026-09-09)
  - `scripts/vendor_fetch.py` (the only networked code in the repo), `vendor/<source>/<date>/`
    with a generated `MANIFEST.toml` per snapshot (URL, fetch date, SHA-256, licence).
  - Snapshots taken 2026-09-09: CycloneDX `cryptography-defs.json` (107 KB) + its schema,
    std-curves 15 category files + schema, OpenSSL `objects.txt` (82 KB). 649 KB total.
  - `tests/test_vendor_snapshots.py` verifies bytes against manifest hashes **offline**, and
    rejects any snapshot whose declared licence is not on the permitted list.
  - CI: `generated` job (fails on hand-edited or stale generated code) and `snapshot-drift`
    (non-blocking, reports upstream movement). `make generated` joins `make check`;
    `make vendor` stays manual and out of `check` — it is the only networked step.
  - mypy now covers `scripts/` too: a generator type error is a knowledge-base error.
- [x] **Phase 1 — identity layer + generator** (done 2026-09-09)
  - Vendored IANA `tls-parameters-4/8.csv` alongside the existing snapshots;
    `scripts/generate_identity.py` -> `x1/identity_generated.py`, wired into `make
    generated` and CI. `schema.py` gained `OidEntry`, `AlgorithmVariant`,
    `AlgorithmFamilyDef`, `TlsCodePoint`.
  - **1,348 OIDs** (was 25 across profiles), **98 algorithm families** with
    standardisation references and variant naming patterns, **356 TLS cipher suites**
    and **59 supported groups** carrying IANA's own `Recommended` column as recorded
    data rather than our judgement.
  - **PQC OIDs came free.** OpenSSL's `objects.txt` already carries the NIST CSOR
    registrations (ML-KEM 512/768/1024, ML-DSA 44/65/87, the SLH-DSA set), so the
    plan's "record the CSOR OIDs by hand" step is unnecessary — all pinned by test.
  - **Parsing `objects.txt` correctly took three corrections**, each found because the
    parser was made to fail loudly on an unresolvable arc rather than skip it:
    1. `!Alias <name> <parent> <arcs>` *defines* an arc name, it is not a rename.
       Misreading it orphaned `aes`, `sigAlgs` and `nistAlgorithms` — silently
       dropping AES-GCM, the whole NIST arc and every PQC OID while yielding a
       healthy-looking 919 entries.
    2. `!module X` opens a naming scope; names inside are referenced prefixed
       (`X9-62_id-fieldType`).
    3. OpenSSL treats `-` and `_` as one character in names: `!Alias
       secg_ellipticCurve ...` is referenced as `secg-ellipticCurve 6`.
    Final: 1,348 OIDs, zero unresolved arcs. The loud check is kept in the generator.
  - **Cross-source corroboration paid off immediately.** Checking curve OIDs (from
    std-curves) against the OID table (from OpenSSL) exposed a **dedup bug in Phase 2's
    generator**: the identity key compared `order` and the field prime as *text*, and
    the categories differ by a leading hex zero (`0x1000…` vs `0x01000…`), so thirteen
    curves were duplicated (B-233 and sect233r1 as separate entries). Fixed to compare
    numerically; **207 -> 194 curves**, name disagreements 8 -> 1.
  - The one remaining disagreement is upstream-vs-upstream and is recorded with its
    resolution: X9.62 names OID 1.2.840.10045.3.0.4 `c2pnb176w1`, OpenSSL's table says
    `c2pnb176v1`.
  - Verified: all 24 distinct profile OIDs present (the Phase 4 wiring precondition);
    the previously hand-vendored CycloneDX enums match the fresh snapshot exactly
    (93 families, 246 curves, no drift), so the earlier vendoring is corroborated.
  - Still not wired into scanning — same as Phase 2, by design. Note for Phase 4:
    1,348 OIDs at ~1 ms per pattern per 10 MiB would be ~1.3 s per file, so the OID
    scanner needs the same tiering treatment the curve table already has.
- [x] **Phase 2 — std-curves parameters** (done 2026-09-09)
  - `scripts/generate_curves.py` -> `x1/curves_generated.py` (checked in, formatter-clean,
    idempotent under `--check`). `schema.py` gained `StandardCurve` and `CurveScanTier`.
  - **248 upstream entries -> 207 mathematically distinct curves**, deduplicated by
    parameters rather than name (P-256 = secp256r1 = prime256v1 is one curve, three names,
    one scan). 248 name aliases and 85 OIDs resolve into it.
  - Scan tiers, from the measured cost (`bytes.find` ≈ 1.06 ms per pattern per 10 MiB):
    20 PRIMARY (scanned by default), 184 EXTENDED (named, parameters carried, off the
    default path), 3 IDENTITY_ONLY (extension/tower fields carry coefficient vectors, not
    integers). Scanning every prime curve would have been ~4,000 patterns — a ~16x N3b
    regression — so identity coverage and scanning coverage are deliberately different sizes.
  - 268 new tests: every prime-field curve's generator is verified against its own curve
    equation (arithmetic done in the test, per form), the modulus bit-length is checked, and
    all ten hand-authored curve constants are cross-checked against the generated table.
  - **Three findings from the gates, all real:**
    1. **Ed448 name collision.** RFC 8032 §5.2's Ed448 (`d = -39081 mod p`) is published by
       std-curves as `Ed448-Goldilocks`; its entry *named* `Ed448` is the 4-isogenous
       twisted variant (`d = 39082/39081 mod p`). Mapping to the obvious name would have
       shipped the wrong coefficient under the right label. Both values verified, mapping
       corrected, collision pinned by its own test.
    2. **Upstream data error:** `Curve383187` declares `bits=283` for a 383-bit prime
       (p = 2^383 - 187). Allowlisted by name with the reason, so the tripwire still fires
       for a genuine truncation instead of being widened into uselessness.
    3. `gost512` (511-bit prime, declared 512) and `Tom-521` (522-bit, declared 521) show
       `bits` is a *nominal* field size; tolerance is ±1, measured across all 157 prime
       curves (154 exact).
  - Not yet wired into N3b — the scanner still reads `profiles.py`. Consuming the generated
    table is Phase 4's job (the compiler), so this phase adds no scan cost yet.
- [x] **Phase 3 — derivation expansion (weak/legacy set)** (done 2026-09-09)
  - **26 -> 38 profiles**, 7 -> 9 constant markers, 47 -> 71 attributable symbols,
    25 -> 35 OIDs. New: `md5`, `keccak-f1600`, `sha3-256`, `sha3-512`, `shake-128`,
    `shake-256`, `rc4`, `des-ede3-cbc`, `blowfish`, `aes`, `aes-128-gcm`, `aes-192-gcm`.
    Every OID was resolved from the Phase 1 identity table rather than from memory.
  - **Two new derived constants, both verified behaviourally, not just structurally:**
    MD5's T-table (RFC 1321 §3.4, `floor(2^32·|sin i|)`) and Keccak-f[1600]'s 24 round
    constants (FIPS 202 §3.2.5 LFSR). Each is fed into a *complete* implementation
    written in the tests and checked against `hashlib` — an independent implementation.
    A single wrong byte changes the digest, so the tables cannot be subtly wrong.
  - **Measured against the real corpus (9 libraries, 84 artifacts), not asserted:**
    - `keccak-f1600/round_constants` hits **5 of 9 libraries** (OpenSSL, BoringSSL,
      Botan, wolfSSL, LibTomCrypt) across every compiler and `-O` level, stripped
      included. A real new detection capability.
    - `md5/t_table` hits **nothing** — and that negative is now recorded in the
      profile. MD5 is plainly present (`MD5_Init`, `EVP_md5` both appear); OpenSSL
      emits the T constants as immediates inside its round macros (T[1] occurs
      isolated, T[1]+T[2] never adjacent), so there is no table to match. Same
      phenomenon already documented for SHA-1's IV. MD5 detection in those builds
      runs through the API symbols.
    - 21 of 22 new symbols confirmed present in real binaries. The one that was not,
      `md5_block_data_order`, was replaced with the names that actually appear
      (`md5_block_asm_data_order`, plus mbedTLS/wolfSSL equivalents) — a miniature
      Phase 5 harvest, and a reminder that plausible-looking symbols are guesses.
  - **Fixed a pre-existing over-specification found while adding the sized AES
    profiles:** the AES S-box was attributed to `aes-256-gcm`, claiming a key size and
    an AEAD mode from a constant that AES-128/192/256 share byte for byte. It now
    hangs off a family-level `aes` profile; the sized profiles carry only their own
    OIDs and API entry points. Keccak's round constants are structured the same way
    from the start (`keccak-f1600`, not `sha3-256`), for the same reason.
  - **Deferrals, re-examined by measurement rather than left as assertions.** Both
    were originally justified on reasoning; scanning all 84 corpus artifacts for the
    constants themselves showed one reason held and one did not:

    | Constant | Present in real binaries? |
    |---|---|
    | Blowfish pi table, little-endian 32-bit words | **yes** — Botan, LibTomCrypt, OpenSSL |
    | Blowfish pi table, big-endian words | no |
    | DES raw FIPS 46-3 S-box bytes | **no — 0 of 84 artifacts** |
    | OpenSSL `DES_SPtrans`, little-endian | **yes** — OpenSSL, BoringSSL |

    - **DES: the deferral was overturned by the same evidence that justified it, and
      the constant now ships.** The blocker was never the concept — it was trying to
      *derive* the composed table. Twenty-four plausible layouts per S-box were
      generated from KAT-verified FIPS 46-3 tables and matched nothing; OpenSSL
      instead *publishes* the table as `crypto/des/spr.h` (Apache-2.0), and its 2,048
      bytes appear verbatim, little-endian, in OpenSSL and BoringSSL builds. Vendored
      as `openssl-des-spr`, generated into `x1/des_tables_generated.py`, and attached
      to a new family-level `des` profile whose claim is deliberately narrow: **an
      OpenSSL-family DES core**, not "DES". mbedTLS's own `SB1..SB8` do not match
      (measured), so its DES is found through symbols. Corroboration is partial and
      labelled: 3 of 8 tables reproduce the P-placed S-box outputs under a fixed
      rotation, computed in the tests from S-boxes independently proven by DES
      known-answer vectors; the other 5 use OpenSSL's own packing, unreproduced.
    - **The original 3DES reasoning, kept because it was right as far as it went:** Implementations do not
      store the published tables; they store preprocessed forms folding the S-box
      lookup together with the P permutation (OpenSSL's `DES_SPtrans`, an 8x64 table
      of 32-bit words; mbedTLS's `SB1..SB8`). A marker built from FIPS 46-3 could
      never fire — worse than no marker, since an empty result reads as "no DES
      here". Doing it properly means deriving a *per-library* preprocessed table, a
      larger job that commits us to one implementation. 3DES is detected meanwhile
      through the API symbols, each verified present in real OpenSSL/BoringSSL builds.
    - **Blowfish: the deferral does not survive the evidence.** The table is present
      in three libraries, the repo already has an independent pi computation (built
      for the MODP-16 cross-check), and the KAT pattern is the one MD5 and Keccak
      just used. The real reason was a batch boundary, and the profile now says so
      rather than implying an obstacle. The measurement also settles a detail that
      would otherwise have been guessed: the table appears **little-endian only**, so
      the marker must use LE words, not the specification's printed big-endian order
      — the same trap MD5's T-table had.
    - RC4 has no constants at all — its KSA builds state from 0..255 — stated so the
      empty marker set reads as a fact rather than an omission.
- [x] **Phase 4 — the X1 compiler** (done 2026-09-24)
  - `scripts/compile_x1.py` -> `x1/compiled.py`, joined to `make generated` and the CI
    `generated` job (last in the sequence, so a stale input fails as itself).
  - **This is the phase that made Phases 0-3 do anything.** A grep for importers of
    `identity_generated` and `curves_generated` across `src/` returned only their own
    generator scripts: 11,656 lines of vendored, mathematically verified data that no
    scanner could see. The catalog was populated and disconnected, which looks exactly
    like a thin catalog from the outside and is why the scorecard (Phase 7) is no
    longer optional.
  - **The OID tiering this plan called for turned out to be unnecessary.** The plan
    assumed catalog growth costs scan time linearly (1,348 OIDs x 1.06 ms/10 MiB
    ~ 1.4 s/file) and proposed tiering as the mitigation. But a DER OID is
    self-describing: tag `0x06`, a length octet, then exactly that many content
    octets. `native/oid_scanner.py` now scans the buffer **once** for the tag/length
    pair and looks each candidate's content up in a dict, so cost is linear in the
    *data* and flat in the *catalog*. Measured on 10 MiB: **79 ms for 334 entries and
    79 ms for 34** — identical, where the old approach would have charged ~354 ms for
    334. Adding an OID is now free at scan time.
  - **Three admission rules keep the 1,348-entry identity table from becoming noise**
    (see the compiler's docstring): a cited crypto arc, leaf-only (an arc node's DER is
    a prefix of every child's), and a minimum length. The first draft of the third rule
    reasoned about content octets and silently dropped **X25519, Ed25519, X448 and
    Ed448** — the whole `1.3.101` arc encodes to three content octets. The corpus test
    caught it; the threshold is stated in TLV terms now and pinned by its own test.
  - **A real over-specification bug fell out of compiling the tables.** `modp-group-14`
    and `modp-group-16` both carry `1.2.840.113549.1.3.1` (PKCS#3 `dhKeyAgreement`),
    which names the scheme and not the group — so a binary embedding it was reported as
    specifically MODP-14 *and* specifically MODP-16. The compiler resolves a
    multiply-claimed OID to the family the claimants share, extending the symbol-level
    refuse-to-over-specify guard to OIDs.
  - **N3b got faster while getting bigger.** Patterns are now deduplicated (422 claims
    collapse to 292 distinct byte strings, exactly the `LE64_LIMBS`/`LE32_LIMBS`/flat
    equivalence this module already documented) and built once per profile set instead
    of once per file. Profile-only N3b: **238 ms -> 110 ms** on 10 MiB. With the 20
    PRIMARY curves added it is 398 ms — 3.4x the constants for 1.7x the original cost.
  - **Gaps closed as side effects, not as separate work:** `secp384r1`'s and
    `secp521r1`'s `b` coefficients (std-curves supplies them; the compiled values are
    re-verified in-test against each curve's own equation), and **all 12 FIPS 205
    SLH-DSA parameter sets** plus their 12 pre-hash variants — the CSOR OIDs were
    already in the identity table, so they needed admitting, not authoring. A leading
    ASN.1 `id-` is normalised off so these do not arrive under a second naming scheme.
  - **Measured delta over all 81 corpus artifacts: 38 -> 126 distinct identities,
    nothing lost anywhere.** OpenSSL 38 -> 126, mbedTLS 18 -> 25, BoringSSL 32 -> 35;
    libsodium and wolfSSL unchanged (neither carries an ASN.1 object table). 0 hits in
    10 MiB of random data.
- [x] **Phase 7 — scorecard** (done 2026-09-24, as required from Phase 2 onward)
  - `scripts/scorecard.py` + a checked-in `docs/scorecard/baseline.json`.
  - **Deliberately not a recall percentage.** There is no citable ground truth for
    "algorithms this library should be detected as having" — documentation describes an
    API surface, not which constants survive `-O2` into a stripped archive — so a
    denominator would be a statement about our own guesses. The unit is a **baseline
    diff**: gained detections are listed by name, and a lost one exits non-zero. Weaker
    than a percentage and considerably harder to game, since widening the catalog
    cannot improve it.
  - Current: 81 artifacts, 11.0 MiB/s across all four tiers.
- [x] **Phase 3 follow-up — ML-KEM/ML-DSA NTT zeta tables** (done 2026-09-25)
  - The long-deferred tables, closed by measurement: ML-KEM stores *plain* residues
    (u16 LE) and ML-DSA *Montgomery* ones (unsigned u32 LE), 17 corpus hits each, while
    the signed forms both reference implementations declare hit nothing. The two schemes
    genuinely differ; one convention for both would have matched neither.
  - Verified behaviourally — each table drives a complete NTT written in the test and
    must round-trip and satisfy the convolution identity against an independent
    schoolbook negacyclic multiply.
  - Attached to new **family-level** `ml-kem`/`ml-dsa` profiles: FIPS 203/204 each define
    one ring per scheme, so the table cannot name a parameter set.
  - Delta: +2 identities across 16 artifacts, nothing lost, ~2 ms scan cost.
- [ ] Phase 5 — corpus symbol harvest
- [ ] Phase 6 — external rule-base import

## Sources

- CycloneDX Cryptography Registry — <https://cyclonedx.org/registry/cryptography/>,
  defs at `github.com/CycloneDX/specification/schema/cryptography-defs.json`
- Standard curve database — <https://github.com/J08nY/std-curves> (MIT)
- OpenSSL `crypto/objects/objects.txt` — Apache-2.0 (OpenSSL 3.x)
- NIST CSOR algorithm registration — <https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration>;
  RFC 9881 (ML-DSA in X.509), RFC 9882 (ML-DSA in CMS)
- capa-rules — <https://github.com/mandiant/capa-rules> (Apache-2.0)
- PQCA sonar-cryptography — <https://github.com/PQCA/sonar-cryptography> (Apache-2.0)
- NIST ACVP pre-generated vector sets —
  <https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>
- Project Wycheproof test vectors — <https://github.com/C2SP/wycheproof> (Apache-2.0),
  `testvectors_v1/` with JSON schemas
- OpenSSL export manifests — `util/libcrypto.num`, `util/libssl.num` (Apache-2.0,
  read per release tag)
- Debian symbols files — `deb-symbols(5)`,
  <https://manpages.debian.org/testing/dpkg-dev/deb-symbols.5.en.html>
- Excluded: Yara-Rules crypto_signatures.yar (GPLv2), Neo23x0 signature-base (DRL 1.1)
