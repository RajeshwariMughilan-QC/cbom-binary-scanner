# ADR 0006 — M8 CBOM emitter: version-independent IR, real schema research, deferred asset types

**Date:** 2026-08-30
**Status:** Accepted — the certificate/protocol/related-crypto-material asset-type
deferral below is closed by [ADR 0008](0008-artifact-config-scanner-scope.md), once M4
existed to supply the real claims these asset types needed.

## Decision

M8 (`_internal/cbom/`) emits CycloneDX 1.6 **and** 1.7 (architecture doc §12: "1.7 is
current and 1.6 is still widely consumed, so we emit both") plus an internal
JSON view, from a version-independent intermediate representation (`ir.py`) — no adapter
ties the internal model to a specific CycloneDX revision. `assetType` is `"algorithm"`
uniformly this phase; certificate/protocol/related-crypto-material asset types are
deferred, same reasoning as ADR 0005's rule 1/3 deferral.

## The schema research this was grounded in, not assumed

Before designing anything, the actual CycloneDX 1.6 and 1.7 JSON schemas were downloaded
directly from `github.com/CycloneDX/specification` (`master` branch — the first attempt
hit a 404 on a guessed path, corrected by checking the real branch name) and inspected
directly, rather than trusting a paraphrase. Concretely: a `WebFetch`-summarized answer
claimed `cryptoProperties.assetType`'s enum was `["symmetric-key", "asymmetric-key", ...]`
— this was checked against QDrishti's own schema-validated `cdx16.py` constants (which said
`["algorithm", "certificate", "protocol", "related-crypto-material"]`) and then confirmed
directly against the raw schema file, which matched QDrishti, not the WebFetch summary. The
summarizing tool was wrong; the lesson generalizes — a secondhand paraphrase of a schema is
not the schema, and this project's "verify, don't assert" discipline applies to reading
external specs the same way it applies to reading bytecode.

Concretely confirmed from the real schema (not from documentation prose):
- `assetType`'s enum is identical in 1.6 and 1.7.
- The real 1.6->1.7 restructuring is narrower than "several fields changed" suggested:
  `algorithmProperties.curve` (free string) is deprecated in favor of `ellipticCurve`, and
  a new `algorithmFamily` field is added — both constrained to real, fixed enumerations (93
  families, 246 curves) embedded directly in the schema's own
  `cryptography-defs.schema.json` subschema. Every other `algorithmProperties` field
  (`primitive`, `mode`, `padding`, `cryptoFunctions`, `classicalSecurityLevel`,
  `nistQuantumSecurityLevel`) is unchanged (`primitive` gains one new enum value,
  `key-wrap`, in 1.7).
- `nistQuantumSecurityLevel` is an integer **0-6** (0 meaning "meets none of the
  categories"), not 1-6 as an earlier secondhand summary claimed.
- `component.evidence.occurrences[]` (`location`/`line`/`offset`/`symbol`) and
  `component.properties` (name/value extension pairs) are both real, existing,
  version-stable fields — the natural home for source-location and vendor-extension data,
  not something to invent.

This is the actual "CycloneDX Cryptography Registry" the architecture doc says to consume
rather than rebuild — it ships embedded in the 1.7 schema itself (two enum lists), not as
a separately-published dataset. Vendored verbatim as two frozensets
(`cyclonedx_registry_data.py`), matching X1's existing "consume, don't rebuild" stance for
the same registry, extended to "don't live-fetch it at runtime" (zero import-time side
effects, consistent with the rest of this project).

## Quantum-risk classification is its own table, not a reuse of `x1`'s `QuantumRisk`

`x1/schema.py`'s `QuantumRisk` enum is a deliberately coarse 5-bucket ordinal
(`BROKEN=0/WEAKENED_LOW=1/WEAKENED=2/RESISTANT=4/RESISTANT_HIGH=5`, gap at 3) built for
X1's own "worse than" comparisons — it collapses real NIST category 3 and 4 findings into
one `RESISTANT` bucket (`x1/profiles.py`'s `ML_KEM_768`/`ML_DSA_65` are both real
category-3 algorithms tagged `RESISTANT`). CycloneDX's `nistQuantumSecurityLevel` wants the
actual category number, so `crypto_registry.py` keeps its own precise, individually-cited
integers (grounded in NIST's published security strength categories: 1~AES-128,
2~SHA-256, 3~AES-192, 4~SHA-384, 5~AES-256 — the same page the schema's own field
description links to) rather than reusing `x1`'s coarser bucket. OIDs are still reused
from `x1`'s already-verified `DetectionProfile` data wherever a name matches — never
re-derived.

**A repo-wide grep before writing this table confirmed no producer sets
`CryptoParameters.key_size`, `curve`, `hash_algorithm`, or `oid` today** — only the JVM
resolver's transformation parser sets `mode`/`padding`. This means, honestly, a bare `"AES"`
finding cannot be quantum-classified precisely today (128 vs. 256-bit is unknowable from
the name alone) — the table's entry for `"AES"` sets `nist_quantum_security_level=None` on
purpose, per the architecture doc's own rule ("leave the field empty rather than
guessing"), not as an oversight.

**The table covers two distinct naming conventions found in real, currently-reachable
evidence** — confirmed by reading `pipeline.py` directly, not assumed: the JVM/.NET
resolvers' JCA/BCL-style names (`"AES"`, `"RSA"`, `"SHA256"`) and `x1`'s N3b bignum scanner's
own lower-case hyphenated `registry_ref` names (`"curve25519"`, `"secp256r1"`,
`"aes-256-gcm"`), the latter genuinely different enough (e.g. `"aes-256-gcm"` normalizes to
a different lookup key than `"AES256"`) that a real gap would have shipped without checking
both conventions explicitly.

## Why the two adapters gate registry-constrained fields instead of trusting the IR

CycloneDX's schema sets `additionalProperties: false` plus a strict `enum` on
`algorithmFamily`/`ellipticCurve` — one value outside either set fails `cyclonedx validate`
outright (confirmed by QDrishti's own `cdx16.py`, which exists specifically as "the ONE
CycloneDX 1.6 conformance choke point" for exactly this reason). `cyclonedx_17.py` checks
the IR's `algorithm_family`/`curve` against the vendored registry sets before emitting
either field, omitting on no match. This is not a hypothetical: `crypto_registry.py`'s own
`"RSA"` entry sets `algorithm_family="RSA"`, but the real registry has no bare `"RSA"`
family (only the specific `RSAES-OAEP`/`RSASSA-PSS`/etc. scheme names) — a real,
naturally-occurring case the test suite verifies is handled by omission, not by a
`cyclonedx validate` failure.

## What stays deferred, and why

Same standard as ADR 0005: certificate/protocol/related-crypto-material asset types need
M4 (X.509/TLS-config scanning) to produce real claims to back them — writing that mapping
now, with nothing upstream to feed it, would be exactly the over-scoping mistake this
project's standards exist to catch. `CryptographicAsset.hypothesis` is always
`AlgorithmFamily | SpecificAlgorithm` today; there is no certificate/protocol hypothesis
type anywhere upstream to even carry the claim. **Update (ADR 0008): M4 now exists** —
`evidence.py` gained `CertificateMaterial`/`RelatedCryptoMaterial`/`ProtocolConfig`, and
both CycloneDX adapters gained the corresponding real `certificateProperties`/
`relatedCryptoMaterialProperties`/`protocolProperties` emission blocks; see ADR 0008 for
the real schema fields this was grounded in. Migration-urgency scoring beyond a plain
boolean, and CycloneDX's `dependencies`/`compositions` graph sections, are still deferred
for the same reason — no real input exists yet to ground them in.
