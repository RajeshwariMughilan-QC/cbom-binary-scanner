# 0012 — Finite-field DH groups and Twofish tables (W5, second slice)

**Written:** 2026-10-03. **For:** `scripts/generate_group_constants.py`, the
`x1/group_constants_generated.py` it writes and `x1/group_profiles.py`. **Extends:**
[0007](0007-primitive-constant-tables.md) (whose "not done" list carries both items) and the
attribution rule of commit `4708fc2` ("a structured curve prime is not evidence on its own").

## The problem

A stripped binary that negotiates finite-field Diffie-Hellman carries the group prime as a
byte string (OpenSSL `bn_const.c`/`ffc_dh.c`, Go, NSS, libssh, OpenSSH `moduli` fallbacks) and
nothing else that names it. The scanner reports no DH from constants today. Twofish is in no
default OpenSSL build but ships in Botan, libtomcrypt, libgcrypt, Crypto++, Go `x/crypto` and
GnuPG; its only constant fingerprint is the q0/q1 permutations and the q-composed MDS tables.

## Prior art and sources, licences read from the vendored files

- **RFC 2409 §6.1/6.2 (Oakley groups 1, 2), RFC 3526 (MODP groups 5, 14-18), RFC 7919
  App. A (ffdhe2048-8192)** — new snapshot `vendor/ietf-dh-groups/2026-10-03/`. RFC 2409 and
  3526 carry the Internet Society Full Copyright Statement (unmodified copies permitted);
  RFC 7919 carries "Copyright (c) 2016 IETF Trust" (Trust Legal Provisions). Each RFC prints
  the prime in hex **and** a closed form beside it: `2^n - 2^(n-64) - 1 + 2^64 * ([2^(n-130) pi]
  + k)` (MODP) and `2^n - 2^(n-64) + ([2^(n-130) e] + k) * 2^64 - 1` (FFDHE). Both are used.
- **Independent oracle:** OpenSSL 3.2 named groups (`openssl genpkey -genparam -pkeyopt
  group:...`, read through `cryptography` 50.0.1). Covers ffdhe2048-8192 and modp_1536-8192;
  OpenSSL dropped Oakley 1/2, so those two are gated by closed form + safe-prime test only.
- **Twofish:** Schneier et al., "Twofish: A 128-Bit Block Cipher" (1998,
  https://www.schneier.com/academic/twofish/) — not an RFC, no redistribution licence, and the
  site returned HTTP 429 to the fetch; not vendored. Its section 4.3.5 4-bit permutations
  t0..t3 are carried verbatim by Go's `x/crypto/twofish/twofish_test.go` (`qbox`, BSD-3-Clause,
  `vendor/twofish-reference/2026-10-03/go-LICENSE` read). Second, independently written
  implementation: Bouncy Castle `TwofishEngine.java` (`bc-LICENSE.html` read: MIT).
  Pinned commits: golang/crypto `b39ff6d6`, bc-java `6d7d611b`.
- **capa-rules `encrypt-data-using-twofish.yml`** (Apache-2.0, already vendored): prefixes of
  Q0, Q1 and four MDS tables. Used as a layout cross-check only. `generate_capa_constants.py`
  recorded that its Q-tables occur in none of the 81 corpus artifacts at the time.
- **findcrypt-yara** (BSD-3-Clause): carries Twofish and no DH groups; cross-check list only.

No source publishes a false-positive rate for prime matching; no threshold is imported.

## Failure modes, ours

1. **Shared prefixes.** Every MODP prime's middle is a prefix of pi, so the first ~100 bytes of
   MODP-1024, -1536 ... -8192 are identical. A prefix marker would report every size at once.
   Only the *whole* prime (and q = (p-1)/2) is matched, through the N3b bignum scanner, whose
   patterns are full-width; sizes differ in their low half (`+k`).
2. **Structured constants (4708fc2).** That rule withholds a constant whose bytes are <25%
   non-00/FF unless an informative parameter of the same identity is also present. Every
   prime here is >= 85% informative (measured in the generator and asserted), so each stands
   alone; the generator would refuse a structured one rather than silently ship it. g = 2 is
   under the 16-byte width floor and is never a pattern.
3. **What a prime proves.** A group prime proves *finite-field DH with that group*, not which
   protocol uses it (TLS, IKE, SSH `diffie-hellman-group14-sha256` all use MODP-2048). The
   finding is attributed at group level (`ffdhe2048`, `modp2048`) with family `ffdh`;
   protocol attribution stays with symbols/strings.
4. **Twofish layout drift.** Implementations store raw q0/q1 (Go, BC, libgcrypt), or
   q-composed MDS columns as 32-bit words (reference code, libtomcrypt, Botan, Crypto++).
   Each is derived, never typed; which ones occur is measured on the corpus.

## Adopt / reject

- **Adopt:** parse each prime from RFC hex; recompute it from the RFC's closed form (pi, e by
  integer series, 64 guard bits) and refuse on mismatch; compare with OpenSSL's named group;
  Miller-Rabin p and q. Scan big-endian and little-endian limb layouts (existing N3b).
- **Adopt:** Twofish q0/q1 derived from t0..t3 by the paper's construction (as Go's `genSbox`
  does), required to equal Go's `sbox` and BC's `P`; MDS over GF(2^8)/0x169 with the
  coefficients 01/5B/EF, RS over /0x14D parsed from Go's `rs`; behavioural KAT = a full Python
  Twofish built only from the generated tables against Go's and BC's test vectors (parsed).
- **Reject RFC 5114 groups:** not requested by W5, and RFC 5114 is itself discouraged.
- **Reject DH generator/subgroup tables:** g = 2 carries no information.

## Amendments

W5's "attach at primitive level": DH groups are their own identities (group-level) rather
than folded into a generic "DH", because RSA-1024/4096-style size distinction is what the
CBOM wants (dossier 0008).

## Outcome (2026-10-03)

Corpus rebuilt for this measurement: 52 `build_corpus.py` artifacts (Botan's gcc builds
skipped by the builder), 19 pinned system packages (NSS re-fetched from snapshot.debian.org
under its pinned SHA-256 after leaving the Debian pool) and the Go toolchains.

- **Every layout occurs in a build** (`--corpus`): Twofish q0/q1 in Botan, Crypto++, libgcrypt,
  libtomcrypt, Nettle; the four MDS tables in Botan, Crypto++, libgcrypt. FFDHE primes in
  OpenSSL, BoringSSL (2048 only), mbedTLS, wolfSSL (2048), GnuTLS, LibreSSL, AWS-LC; MODP
  5/14-18 in OpenSSL, BoringSSL, GnuTLS, LibreSSL, AWS-LC; Oakley 1/2 in OpenSSL and LibreSSL.
  q = (p - 1) / 2 is stored by OpenSSL and GnuTLS (never for Oakley 1/2; kept, it costs one
  pattern each). capa's 2026-09 note that Twofish Q-tables occur in no corpus artifact was
  true of that corpus, which held none of these five libraries' Twofish builds.
- **Identities, same binaries before -> after** (43 artifacts: the 18 reference artifacts plus
  the libgcrypt, Crypto++, Nettle, AWS-LC, LibreSSL packages): nothing lost; gained group-level
  DH in OpenSSL, BoringSSL, mbedTLS, wolfSSL, GnuTLS, AWS-LC, LibreSSL (stripped and not) and
  `twofish` in all four libgcrypt versions. Crypto++, Botan, Nettle and libtomcrypt already reported it
  before this change (by symbols or strings, not measured further here).
- **Reference recall** (`scripts/reference_recall.py`): unchanged at 487/497 unstripped and
  95/99 stripped, because its alias table does not map a group name to the reference's "DH"
  (that script belongs to the scorecard workstream; not edited here). With `modp-group-*` and
  `ffdhe*` aliased to `dh` in a scratch copy, stripped recall is 95/99 -> **97/99** (mbedTLS and
  wolfSSL stripped DH found), unstripped 487/497 unchanged, baseline identical with the alias.
- **Precision:** 300 random System32 PEs (seed 7) -> no DH group or Twofish hit. On known crypto
  DLLs: `bcryptprimitives.dll` all FFDHE + MODP 14-18, `schannel.dll` ffdhe2048-4096 + Oakley 2,
  `IKEEXT.DLL` Oakley 1, 2 and MODP 14 — each a component that implements those groups.
- **Not done:** RFC 5114 groups; Falcon q = 12289 tables and `X25519Kyber768Draft00` (W5 list);
  BoringSSL's/Go's own DH group storage beyond what the bignum scanner's limb layouts cover.
