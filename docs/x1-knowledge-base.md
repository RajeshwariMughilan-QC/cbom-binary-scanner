# X1 — Knowledge base and signature compiler (Phase 4 + gap-closure Step 2)

Covers the module both source docs call the single highest-priority gap: asymmetric/PQC
detection. Source: `src/cbom_binary_scanner/_internal/x1/` (schema, materializer, profiles,
derivations) and its three downstream consumers: `_internal/native/bignum_scanner.py` (N3b),
`_internal/native/constants.py` (N3), and `_internal/native/api_markers.py` (N2).

## X1 is now the actual source of truth, not three parallel systems

A stock-take partway through this project found that N2 (`api_markers.py`) hand-maintained
its own symbol list and N3 (`constants.py`) hand-wrote YARA rules for AES-256/SHA-256,
disconnected from `x1/profiles.py`'s `symbols`/`oids` fields, which nothing consumed. This
was fixed:

- The AES S-box and SHA-256 initial-hash derivation functions moved to
  `x1/derivations.py`, and a new `SHA_256` profile was added — `AES_256` and `SHA_256` now
  carry the derived bytes as `FixedByteMarker`s.
- `native/constants.py` (N3) **generates** one YARA rule per profile `FixedByteMarker` at
  import time, instead of hardcoding rule source. Adding constant-rule #3 is now "add a
  `FixedByteMarker` to some profile", not "edit constants.py".
- `native/api_markers.py` (N2) reads `profile.symbols` across `ALL_PROFILES` and builds a
  symbol → `registry_ref` map — but **only for symbols exactly one profile claims**. A
  symbol two or more profiles list (`EC_KEY_new_by_curve_name`, listed by every
  Weierstrass-curve profile — it's a generic API entry point, not curve-specific) is
  deliberately excluded from that map and falls through as a generic, non-attributed
  marker. This is "refuse to over-specify" applied to symbol matching: the same principle
  the type-level family/specific guard (Phase 1) enforces for hypotheses, just expressed
  as data here (how many profiles claim a symbol) rather than something the type system
  alone can check.
- `native/metadata.py`'s orchestrator lost its own hand-maintained
  `_UNAMBIGUOUS_API_ALGORITHM` table entirely — it now emits algorithm evidence named
  after whatever `registry_ref` `api_markers.py` resolved, so there is exactly one place a
  profile's canonical name is decided.

N3b (bignum constants) was already profile-driven from Phase 4; N2 and N3 catching up means
all four native producers (N2 symbols, N3 constants, N3b bignums, and OID scanning below)
now read from the same profile table (11 profiles originally; 26 after gap-closure Phase 3's
breadth expansion — see below), and a new profile automatically feeds all four without
touching their code — architecture doc §13's "one authoring action produces several
consistent artifacts" pattern, now real for four of the seven eventual downstream types.

## Gap-closure Phase 3 — breadth expansion (11 -> 26 profiles)

14 new profiles, added the same way as the original 11 (algebraic/cited constants only,
independent math checks in `test_profiles.py`, a real corpus round-trip attempt with any
negative result documented honestly): `SECP521R1`/`X448`/`ED448` (three new curves —
P-521's Mersenne prime, and the shared Goldilocks prime RFC 7748/RFC 8032 use for X448 and
Ed448 respectively), `RSA_PSS`/`RSA_OAEP` (real RFC 8017 OIDs, distinct real OpenSSL symbols
from plain RSA's PKCS#1 v1.5 call sites), `DH_MODP_GROUP16` (RFC 3526 §5's 4096-bit prime —
notably, unlike Group 14, OpenSSL's own source cites a genuine closed-form construction for
this one, `2^4096 - 2^4032 - 1 + 2^64*(floor(2^3966*pi)+240904)`, so the hand-transcribed hex
was cross-checked against an independent from-scratch Chudnovsky-algorithm pi computation
rather than trusted as a bare transcription — see `test_profiles.py`), `SHA_1`/`SHA_384`/
`SHA_512` (SHA-1's initial hash is FIPS 180-4's five *fixed* words, not formula-derived, an
exception to the SHA-2 family's fractional-square-root construction; SHA-384/512 extend
`derivations.py`'s SHA-256 approach to a shared, parameterized function), `CHACHA20_POLY1305`
(RFC 8439's real "expand 32-byte k" constant; deliberately has no `oids` — confirmed the
IANA AEAD-parameters registry uses its own non-OID numbering, so leaving it empty is the
honest choice), and `ML_KEM_512`/`ML_KEM_1024`/`ML_DSA_44`/`ML_DSA_87` (FIPS 203/204 share
one ring modulus across every parameter set within each scheme, so these four reuse
`ML_KEM_768`/`ML_DSA_65`'s already-verified scalars directly — only each parameter set's
real, separately-assigned OID differs).

**Real corpus confirmation, same discipline as the original 11**: `corpus/build/openssl`'s
`libcrypto.a` hits OIDs for `ed448`/`rsa-oaep`/`rsa-pss`/`sha-1`/`sha-384`/`sha-512`/`x448`,
bignum constants for `secp521r1`/`x448`/`modp-group-16`/all four new PQC parameter sets, and
`FixedByteMarker`s for `sha-384`/`sha-512`/`chacha20-poly1305`. **One honest negative
result**: `SHA_1`'s `initial_hash` marker does not hit in either `openssl` or `boringssl`'s
`libcrypto.a`, even though its OID does — plausibly because a 5-word IV is small enough that
real compilers emit it as immediate loads rather than a static table, unlike the larger
SHA-2 IVs. Documented directly in `profiles.py`'s `SHA_1` sources tuple, not hidden.

**SLH-DSA follow-up, landed separately**: `SLH_DSA_SHA2_128S` (FIPS 205's smallest/most
common variant — id-slh-dsa-sha2-128s, NIST CSOR sigAlgs 20, immediately following
ML-DSA-44/65/87's 17/18/19; symbol confirmed against PQClean's real
`crypto_sign/sphincs-sha2-128s-simple/clean/api.h`). A hash-based (Merkle-tree/WOTS+)
signature scheme with no field prime — `big_integer_constants=()` is the correct,
precedented shape here (RSA's profile already established it), not a gap. **Real corpus
confirmation required going out and getting it**: `corpus/build/openssl`'s own fixture is
pinned to 3.3.2, which predates OpenSSL's SLH-DSA support (added in 3.5.0, the same cutover
version ADR 0007 already cites for this library's other PQC additions) — so rather than stop
at that honest negative result, a purpose-built real fixture
(`tests/fixtures/native/libcrypto_openssl_3_5_8_x86_64.a`, built by cloning tag
`openssl-3.5.8` and running the exact `Configure`/`make build_libs` invocation
`corpus/recipes.py`'s own `openssl` recipe uses, as a one-off rather than a corpus-wide
recipe change) confirms the OID for real — see `test_oid_scanner.py`. The other 11 FIPS 205
parameter-set variants (SHA2/SHAKE × 128/192/256 × s/f) remain a real, tracked follow-up,
not silently closed out by adding just one.

**Explicitly deferred, not silently dropped**: the roadmap's "ECDSA+ECDH as operation-level
identities" item (underspecified — the schema has no operation-level-identity concept today;
resolving that is a design question of its own, not a profile-data addition). M5's
library-fingerprint breadth (LibreSSL/AWS-LC/libgcrypt/Crypto++/nettle) is a separate,
not-yet-started roadmap item.

## OID scanner — the second signature-compiler consumer

`x1/oid.py` DER-encodes a profile's dotted-notation `oids` (X.690 §8.19 — first two arcs as
`40*arc1+arc2`, remaining arcs base-128 encoded), verified against five independent,
already-published byte sequences (`cbom-scanner-development-context.md` §7.4 —
rsaEncryption, id-ecPublicKey, prime256v1, secp384r1, Ed25519 — not re-derived, just
cross-checked). `native/oid_scanner.py` scans for the resulting DER bytes the same way
`bignum_scanner.py` scans for materialized big integers.

**Confirmed against real compiled code, not just synthetic buffers:** OpenSSL's
`libcrypto.a` embeds DER-encoded OIDs for five profiles at once (`rsa`, `curve25519`,
`ed25519`, `secp256r1`, `sha-256`) — its internal OID object table stores algorithm
identifiers as literal DER bytes. BoringSSL's `libcrypto.a` embeds `sha-256`'s. Neither
libsodium, mbedTLS, nor wolfSSL showed a hit in this pass — consistent with those libraries
generally not carrying an internal ASN.1 object-identifier table shaped the way OpenSSL's
and BoringSSL's are (worth revisiting once the full corpus matrix, not just one build
config per library, has been checked).

## Why profiles are Python, not YAML

The original plan (and the architecture doc's own sketch, §13) describes profiles as YAML
referencing algebraic expressions like `2^255 - 19`. That doesn't actually work: YAML has
no notion of an unevaluated expression — a YAML scalar is either the string `"2^255 - 19"`
(which would need `eval()` to become a number) or the literal 78-digit integer typed out by
hand (exactly the transcription risk the whole "algebraic, not hand-typed" principle exists
to avoid). Since this project's own security standard rules out `eval()` categorically (see
`docs/decisions/`), YAML-with-embedded-expressions was never a viable path — not a
YAML-vs-Python style preference, a real constraint.

**Profiles are Python source instead** (`profiles.py`): `CURVE25519_PRIME = 2**255 - 19` is
itself the algebraic expression, executed by the language rather than a custom parser, and
git-blameable/diffable the same as any other code. This is arguably *more* traceable than a
YAML file would have been, not less.

## The verification standard every constant here is held to

Every profile constant is either:
1. A direct algebraic expression (`2**255 - 19`, `2**23 - 2**13 + 1`), or
2. Computed by a short derivation function checked into the module (`ML_KEM_768_QINV =
   pow(ML_KEM_768_Q, -1, 65536)`), or
3. A fixed protocol byte sequence cited to its defining RFC/standard (RSA's DigestInfo
   prefix — there's no "algebraic form" of an ASN.1 DER encoding, only a citation).

**Nothing is hand-typed hex trusted from memory alone.** Where a constant couldn't be
independently verified within this pass, it's omitted rather than shipped on faith:
- `secp384r1`'s and `secp521r1`'s curve coefficients `b` — no independent check was
  available for either (unlike `secp256r1`, verified against the published FIPS 186-4
  generator point via the curve equation `y² = x³ - 3x + b mod p`).
- The full ML-KEM-768 / ML-DSA-65 NTT zeta *tables* (128 and 256 entries respectively) —
  the scalar parameters (`q`, `qinv`, `R`, `zeta`) are verified algebraically in
  `tests/_internal/x1/test_profiles.py`, but generating the complete bit-reversed tables
  correctly requires matching the reference implementation's exact convention, which needs
  cross-validation against PQClean/pqcrystals source this pass didn't have time to do
  rigorously.

`tests/_internal/x1/test_profiles.py` runs the actual checks: primality (Miller-Rabin) on
every modulus, the RFC 3526 Group 14 prime's safe-prime structure (`p` and `(p-1)/2` both
prime — an extremely strong integrity check on a 2048-bit transcription), the ML-KEM/ML-DSA
scalar relationships, and the secp256r1 curve-equation check. These aren't incidental —
they're the actual verification steps performed while writing `profiles.py`, captured as
permanent regression tests.

## The materializer

`materializer.py` is a set of pure `int -> bytes` transforms, each independently testable
by reconstructing the original value from the output via a *differently-written*
recombination routine (`tests/_internal/x1/test_materializer.py`) — never by asserting a
function's output equals itself run through the same logic.

**A real nuance found while testing against the Phase 0 corpus, not anticipated in
advance:** `LE64_LIMBS` and `LE32_LIMBS`, as implemented, produce byte-identical output to a
flat little-endian encoding (and to each other) whenever a value's byte length divides
evenly into both limb widths — confirmed directly: Curve25519's prime hits both
representations at the identical offset in `corpus/build/libsodium/.../libsodium.a`. This
is not a bug; it only starts to matter (and the two representations start to genuinely
differ from each other and from a flat encoding) when an implementation stores a value in
an *over-allocated* limb count — a real pattern multi-precision libraries use for
alignment/register-count reasons — which `bignum_scanner.py` doesn't yet scan for at
multiple sizes (documented there, not silently missing).

## N3b — the scanner

`bignum_scanner.py` materializes every profile's constants at a tightly-packed byte length
and searches for each resulting pattern via `bytes.find` — the same exact-match technique
YARA (N3) uses, just for algebraically-derived patterns instead of hand-typed ones.
Confirmed against real compiled code: `CURVE25519.big_integer_constants[0]` (`p`) is found
in the real `libsodium.a` corpus artifact as `LE64_LIMBS`/`LE32_LIMBS` — libsodium's
scalarmult implementation stores the field prime as a flat 32-byte little-endian array.

Montgomery-form and radix-51/radix-25.5 representations are only attempted where they're
meaningful (a modulus constant, or a ~255-bit constant on a Curve25519-family profile
respectively) — not every representation for every constant, to keep the search space
proportionate.

## Constants deliberately not shipped, with the measurement behind each

Legacy-cipher constants were decided by measurement against the Phase 0 corpus
(84 artifacts, 9 libraries) on 2026-09-09, not by reasoning about what the standards
print:

| Constant | Present in real binaries? |
|---|---|
| Blowfish π table, little-endian 32-bit words | **yes** — Botan, LibTomCrypt, OpenSSL |
| Blowfish π table, big-endian words | no |
| DES raw FIPS 46-3 S-box bytes | **no — 0 of 84 artifacts** |
| OpenSSL `DES_SPtrans`, little-endian (2,048 bytes) | **yes** — OpenSSL, BoringSSL |

- **DES — shipped, in the only form that works.** The published FIPS 46-3 S-boxes are
  in nothing, because implementations embed the S-box *composed with the P
  permutation*. The resolution was not to derive that composition (24 plausible
  layouts per S-box were tried against real binaries; none matched) but to take it
  from OpenSSL, which publishes the table as `crypto/des/spr.h` under Apache-2.0. It
  is vendored, generated into `x1/des_tables_generated.py`, and its 2,048 bytes match
  verbatim in OpenSSL and BoringSSL builds. The marker lives on a family-level `des`
  profile, and its claim is deliberately narrow: **an OpenSSL-family DES core**, not
  "DES". mbedTLS keeps its own `SB1..SB8` and does not match — measured, and stated in
  the profile — so its DES is found through symbols.

  Corroboration is partial and labelled as such: 3 of the 8 tables reproduce the
  P-placed S-box outputs under a fixed rotation, computed in the tests from S-boxes
  independently proven by DES known-answer vectors. The other 5 use OpenSSL's own
  index and word packing, which has not been reproduced.
- **Blowfish — worth adding, simply not scheduled yet.** The π-derived P-array and four
  S-boxes (1,042 32-bit words) are present in three libraries, `x1/derivations.py`
  already has the π machinery from the MODP-16 cross-check, and the verification
  pattern is the one MD5 and Keccak use. Note the storage order: the table appears
  **little-endian only**, so a marker must use LE words rather than the specification's
  printed big-endian order.

The general rule these illustrate: before deriving a constant, check whether real
binaries contain it. A perfectly correct constant that no compiler ever emits is a
false negative that looks like a clean scan.

## What's not done yet, tracked explicitly

- **The CycloneDX Cryptography Registry and `std-curves` are not vendored.**
  `registry_ref` fields are plain strings (`"curve25519"`, `"secp256r1"`) rather than IDs
  resolved against the actual upstream registry — the decision to consume rather than
  rebuild that registry (handoff doc §5) still holds; this pass simply didn't reach the
  vendoring step. A future pass fetches a dated snapshot with source URL and fetch date
  recorded (per `docs/decisions/0001-phase-plan.md`'s original plan), or falls back to
  hand-authoring just the ~10 entries these profiles need, flagged as a stopgap.
- **secp384r1's `b` coefficient**, as above.
- **Full ML-KEM/ML-DSA zeta tables**, as above.
- **Over-allocated limb-count scanning** in `bignum_scanner.py`, as above.
- **A signature *compiler*** that generates YARA rules / structural signatures / a
  library-to-algorithm mapping table from profiles automatically (architecture doc §13's
  "one authoring action produces seven consistent artifacts") isn't built — Phase 4 wires
  profiles directly into one consumer (`bignum_scanner.py`); generalizing to the other six
  downstream artifact types is future work once more of those consumers (N5, M5, M8) exist
  to receive them.
