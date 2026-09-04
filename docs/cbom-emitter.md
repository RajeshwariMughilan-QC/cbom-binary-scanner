# M8 — PQC risk classification and CycloneDX CBOM emission

Source: `src/cbom_binary_scanner/_internal/cbom/`. This is the last stage of the pipeline —
every module before it (M2 managed-code, M3 native, M7 correlator) feeds
`ScanResult.assets`; this package turns that into an actual, standards-conformant CBOM
document plus a version-independent internal representation. See
`docs/decisions/0006-cbom-emitter-scope.md` for the design rationale and the real schema
research this was built on.

## Version independence (`ir.py`, `compiler.py`)

Nothing outside `cyclonedx_16.py`/`cyclonedx_17.py` knows a real CycloneDX field name —
architecture doc §12's own instruction: "keep [the internal model] independent and put a
thin, replaceable adapter at the output boundary." `compiler.py`'s `build_cbom_ir()` is the
one place that reads back through `CryptographicAsset.occurrences` to the underlying
`EvidenceRecord`s — `CryptographicAsset` itself carries no `Location`/`CryptoParameters`,
only evidence IDs — recovering source locations (-> `CbomOccurrence`, one per real
occurrence) and any actually-set `mode`/`padding`/`curve` (never inventing one the evidence
didn't provide).

## Quantum-risk classification (`crypto_registry.py`, `pqc_classifier.py`)

A name -> classification table, grounded in the architecture doc's own risk table refined
against NIST's real published PQC security strength categories (Category 1 ~ AES-128,
2 ~ SHA-256, 3 ~ AES-192, 4 ~ SHA-384, 5 ~ AES-256 — the same page CycloneDX's own
`nistQuantumSecurityLevel` schema field cites). Every entry cites its source in a code
comment — no invented numbers. Covers both algorithm-name conventions currently reachable
in real evidence: JCA/BCL-style names from the JVM/.NET resolvers (`"AES"`, `"RSA"`,
`"SHA256"`, ...) and `x1`'s own lower-case hyphenated `registry_ref` names from the N3b
bignum scanner (`"curve25519"`, `"secp256r1"`, `"aes-256-gcm"`, ...) — confirmed by reading
`pipeline.py` directly (`SpecificAlgorithm(name=hit.registry_ref)`), not assumed.

**The design rule this table exists to enforce, matching architecture doc §12 exactly**:
"when we could not resolve the parameters, we leave the field empty rather than guessing."
A bare `"AES"` (JVM/.NET evidence never captures key size — confirmed by a repo-wide grep:
no producer sets `CryptoParameters.key_size` today) gets `nist_quantum_security_level =
None`, not a guessed 128-or-256 default. PQC round-3 candidate names with a real
NIST-standardized successor (`"Kyber"` -> `ML-KEM`, `"Dilithium"` -> `ML-DSA`) are
normalized; candidates with no successor (`"Falcon"`, `"NTRU"`, `"SABER"`, ...) are left
with `algorithm_family = None` — the CycloneDX registry genuinely has no slot for them, so
omitting the field is correct, not a gap.

**Not the same thing as `x1/schema.py`'s `QuantumRisk` enum.** That enum is a deliberately
*coarse* 5-bucket ordinal (0/1/2/4/5, gap at 3) for X1's own "worse than" comparisons — it
collapses real NIST category 3 and 4 findings into one `RESISTANT` bucket (see
`x1/profiles.py`'s `ML_KEM_768`/`ML_DSA_65`, both real category-3 algorithms tagged
`RESISTANT`). CycloneDX's `nistQuantumSecurityLevel` wants the real category number, so
this table keeps its own precise, individually-cited integers instead — reusing `x1`'s
OIDs (never re-deriving one `x1` already owns) but not its coarser risk bucket.

## The CycloneDX Cryptography Registry (`cyclonedx_registry_data.py`)

**Real schema research, not assumed**: downloaded the actual CycloneDX 1.6 and 1.7 JSON
schemas directly from `github.com/CycloneDX/specification` (`master` branch), and
independently caught a `WebFetch`-summarized answer flatly wrong about `cryptoProperties.
assetType`'s enum before trusting anything from it — cross-checked against QDrishti's own
schema-validated `cdx16.py` constants instead, then confirmed against the raw schema file.
Concretely confirmed: `assetType` (`["algorithm", "certificate", "protocol",
"related-crypto-material"]`) is unchanged between 1.6 and 1.7; the real 1.6->1.7
restructuring is `algorithmProperties.curve` (a free string) being deprecated in favor of
`ellipticCurve`, and a new `algorithmFamily` field — both constrained to real, fixed
enumerations (93 families, 246 curves) embedded directly in the 1.7 schema. **This
enumeration *is* the "CycloneDX Cryptography Registry" the architecture doc says to
consume, not rebuild** — it ships inside the schema itself, not as a separate dataset.
Vendored verbatim as two frozensets (a static snapshot, matching X1's own "consume, don't
rebuild" stance, extended to "don't live-fetch at runtime" — zero import-time side effects,
consistent with the rest of this project).

**Gated, never guessed**: CycloneDX's schema sets `additionalProperties: false` plus a
strict `enum` on both fields — writing a value outside either set fails `cyclonedx
validate` outright. `cyclonedx_17.py` checks the IR's `algorithm_family`/`curve` against
the vendored sets and omits the field when there's no match (a real, naturally-occurring
case: `crypto_registry.py`'s own `"RSA"` entry sets `algorithm_family="RSA"`, but the real
registry has no bare `"RSA"` family — only the specific `RSAES-OAEP`/`RSASSA-PSS`/etc.
scheme names — so a real RSA finding's `algorithmFamily` is correctly omitted from 1.7
output, confirmed by a dedicated negative-control test, not a synthetic one).

## `component.evidence.occurrences` and `component.properties`

Both real, existing CycloneDX fields (unaffected by the 1.6->1.7 cryptography
restructuring), confirmed against the actual schema before use: `evidence.occurrences[]`
(`location`/`line`/`offset`/`symbol`) is the natural, standard home for multi-occurrence
source-location reporting — no invented field needed. Migration advice, "harvest now,
decrypt later" flagging, composite-asset links, and the correlator's own confidence rating
have no dedicated CycloneDX field, so they're carried as `"cbom:"`-prefixed
`component.properties` name/value pairs — a documented, schema-legal extension point (not
`additionalProperties: false`-restricted the way `cryptoProperties` is), the same
vendor-extension convention real-world CycloneDX producers use.

## Real fixtures and validation

Every emitted document, in every test that produces one, is validated with
`jsonschema.validate()` against the real, vendored CycloneDX 1.6/1.7 schemas
(`tests/fixtures/cyclonedx/`, including their `cryptography-defs`/`jsf-0.82`/`spdx` $ref
dependencies, resolved fully offline via a local `referencing.Registry` — no network access
needed to run the tests) — the same "validate against real ground truth" discipline used
everywhere else in this project (`javap`, `System.Reflection.Metadata`, the real
BouncyCastle jar), applied here to the output boundary instead of an input parser. Built
against real `ScanResult`s from the existing JVM/.NET fixtures (`CryptoIl.dll`,
`CryptoUsage.dll`, the real two-class JVM jar) rather than hand-built
`CryptographicAsset`s where a real one is available.

## What stays explicitly out of scope, and why

- **Certificate/protocol/related-crypto-material asset types with real properties.** No
  upstream module produces the X.509/TLS-negotiation/key-material data that would back them
  honestly — `assetType` is `"algorithm"` uniformly this phase, including for the two JVM
  factory operations that aren't strictly algorithms (`certificate_factory`,
  `tls_context`), consistent with how the correlator already treats them today. M4 is the
  evidence-gated prerequisite for the other three asset types, per the correlator's own
  precedent (ADR 0005) for deferring work until its real inputs exist.
- **Migration-urgency scoring beyond a plain boolean.** The architecture doc calls for
  "priority weighting" for harvest-now-decrypt-later exposure; a full scoring model needs
  real-world usage data (long-lived data-at-rest key vs. ephemeral session key) this project
  doesn't have yet.
- **Live-fetching the CycloneDX registry from upstream.** Vendored as a static snapshot
  instead — see above.
- **`dependencies`/`compositions` graph sections.** Those describe component-to-component
  relationships at the SBOM level (M5/SCA territory); this phase emits the cryptographic
  asset components themselves, not a dependency graph.
