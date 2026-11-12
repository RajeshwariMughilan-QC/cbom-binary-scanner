# 0029 — C call-site parameters, s2n-tls: what a security policy name means

**Written:** 2026-11-12. **Status:** done 2026-11-12 (results in the last section).
**For:** the optional `--ghidra` pass (`params/`), after libsodium / libargon2 (0026): the TLS
settings a native binary chooses through AWS's s2n-tls. Inventory facts only. Same engine and
method as 0020 - 0022, 0025, 0026.

## Why

s2n-tls has no per-algorithm calls. A program picks **one security policy by name** --
`s2n_config_set_cipher_preferences(config, "20240501")` or `"default_tls13"` -- and the policy
decides everything: the lowest TLS version, the cipher suites in order, the key-exchange groups
(including post-quantum hybrids), the signature schemes. Today the scanner reports only "TLS":
the user's knowledge base says so itself (`C/s2n/NOTES.md`: "a security policy's contents
("default_tls13", "20240501") are not read yet"). This module reads the name and reports what it
stands for.

## 1. Sources (checked 2026-11-12)

| Source | Content | Licence | Use |
|---|---|---|---|
| QuantShield KB `C/crypto_api_spec/s2n_crypto_api_spec.csv` (commit `cd86e31`) | 30 rows, **27 decision points**: config / connection constructors, the two `*_set_cipher_preferences`, x509-verification switches, trust store, client auth, session tickets, DH params, cert-chain loading | internal; header-derived rows inherit s2n's Apache-2.0 | coverage denominator |
| KB `C/s2n/` | `s2n.h` and the security-policy chapter of the usage guide at 1.5.7; `s2n_1.5.7_functions.csv` | Apache-2.0 | API cross-check |
| **s2n-tls itself** (github.com/aws/s2n-tls; newest tag **v1.7.13**, 2026-10-27; tags back to v0.x) | `tls/s2n_security_policies.c` (2,827 lines at v1.7.13, **216 policy names**), `tls/s2n_cipher_preferences.c`, `s2n_ecc_preferences.c`, `s2n_kem_preferences.c`, `s2n_signature_scheme.c`, `s2n_cipher_suites.c` (IANA names), `api/s2n.h`, `CMakeLists.txt` | **Apache-2.0** | the numbers and names, through a generator |
| PQCA sonar-cryptography, CodeQL `experimental/quantum` | no C beyond OpenSSL; no s2n | Apache-2.0 / MIT | none |
| testssl.sh / sslyze (already bench adapters) | probe a running server | GPL / AGPL | different question (network, run time); not used |

No licence question: s2n-tls is Apache-2.0.

## 2. Prior art

No published work reads s2n security policies out of binaries. Source-level tools (Semgrep
rules, the KB above) stop at "TLS configured". s2n's own documentation lists each policy's
contents in a table (`docs/usage-guide/topics/ch06-security-policies.md`) -- the same facts this
module derives from the code, so the two cross-check.

## 3. What the binary contains (verified at v1.7.13)

1. **The policy is a string constant** at the call: `{"str": "20240501"}`, the value kind the
   engine already reads (liboqs, 0025).
2. **Each name maps to a policy struct**: `{ .version = "20240501", .security_policy =
   &security_policy_20240501 }`; the struct names a minimum protocol version
   (`S2N_TLS12`), cipher preferences, KEM preferences, signature preferences, ECC preferences.
3. **Dated policies are meant to stay fixed; aliases move.** `"default"` is
   `security_policy_20251014` at v1.7.13, `"default_tls13"` is `20240503`, `"default_fips"`
   `20251015`, `"default_pq"` `20250721`; older releases point the aliases elsewhere. The
   generator checks that a dated policy's contents are identical at every vendored release (a
   difference is reported, not merged).
4. **The soname never changes**: `SOVERSION ${VERSION_MAJOR}` = `libs2n.so.1` for every 1.x
   release. Unlike libsodium or liboqs, the soname cannot name the release; an alias can only be
   resolved to what every release agrees on, or narrowed by an API that only some releases
   export (question 2).
5. **Where s2n is used.** Ubuntu 24.04 does not package s2n-tls at all (`apt-cache search`:
   nothing). Fedora ships `s2n-tls` (`libs2n.so.1`) with the AWS C runtime (`aws-c-io`), which
   is how most programs reach it. Many programs link it **statically** (the AWS CRT for Python
   / Java / Node, the AWS SDK for C++): those are the stripped-static case, out of scope here.

## 4. Design (additive)

- **Vendored** (`scripts/vendor_fetch.py`, source `s2n-tls-policies`): the six policy sources
  above, `api/s2n.h`, `CMakeLists.txt`, `LICENSE`, at the last patch of each minor line
  (v1.3.x, 1.4.18, 1.5.27, 1.6.4, 1.7.13 -- proposed) plus **the alias lines only** of every
  tag (a derived file, a few KB each) so the alias history is complete.
- **Generator** `scripts/generate_c_param_rules_s2n.py`: parses the C initialisers (designated
  initialisers, arrays of pointers to suites / curves / KEM groups / signature schemes) into
  `s2n_tables_generated.json`: policy name -> minimum TLS version, cipher suites (IANA names
  from `s2n_cipher_suites.c`), groups (curves + PQ hybrids, IANA names), signature schemes.
- **Rules** (`c_rules_s2n.toml`): `s2n_config_set_cipher_preferences` /
  `s2n_connection_set_cipher_preferences` arg 2 -> decoders `s2n_policy_*` giving
  `tls_versions`, `cipher_suites`, `tls_groups`, and the policy name itself (question 1). The
  other KB decision points: `s2n_config_disable_x509_verification` and friends are
  configuration events (operation `config`, no parameter) as the KB already models them.
- **No engine change** expected: strings at a call are read today.

## 5. Measurement plan

1. **API coverage**: KB 27 decision points vs rules (`param_api_coverage.py`).
2. **Ground truth**: `crypto-bench/studies/cparams` programs `t01`-`t05` built against s2n-tls
   at two or three releases (dated policies, each alias, a policy chosen at run time, a policy
   through a helper, per-connection override), x86-64 -O0 / -O2 / stripped + aarch64 -O2.
   **wrong = 0** is the gate.
3. **Real programs**: Fedora 43's packages that require `libs2n.so.1` (fetched and unpacked in
   a throwaway container, nothing installed -- as for liboqs).

## 6. Expected gaps

- Static links (the AWS CRT bindings, the C++ SDK): no import, not analysed here.
- Aliases when no release can be told: only what every release agrees on.
- Policies chosen at run time (from a config file): no value, by design.
- Programs that use the AWS C runtime (`aws_tls_ctx_options`) rather than s2n directly: the
  policy is chosen inside aws-c-io from an enum (`AWS_IO_TLS_CIPHER_PREF_*`); a possible
  follow-up rule set, listed here, not in this module.

## 7. Questions for the user

1. **How to report a policy.** Proposed: `tls_versions` = the versions the policy allows
   ("TLS 1.2, TLS 1.3"), `cipher_suites` and `tls_groups` = its lists, and the policy name
   itself in `parameter_set` ("20240501", "default_tls13") so the inventory keeps what the
   program wrote. Signature schemes: add a field `signature_algorithms`, or leave them out?
2. **Aliases ("default", "default_tls13", "default_pq", "default_fips").** Proposed: report the
   alias name always; its contents only where every vendored release agrees, plus narrowing by
   release-only exports when the binary imports one. Alternative: always report the newest
   release's contents with a note (more detail, but could be wrong for an old library).
3. **Release set**: the last patch of each minor line from v1.3 (proposed), or every tag?
4. **aws-c-io's cipher-preference enum** (section 6): include in this module, or later?

## Decisions (2026-11-12)

1. A policy is reported as its contents -- `tls_versions`, `cipher_suites`, `tls_groups` -- plus
   its name in `parameter_set`. Signature schemes are left out (no new field).
2. Aliases: the name always; contents only where every vendored release agrees, narrowed by
   release-only exports when the binary imports one. Never the newest release's contents as a
   guess.
3. Release set: the last patch of each minor line from v1.3, plus the alias lines of every tag
   (default taken, no objection).
4. aws-c-io's cipher-preference enum: later, not in this module (default taken).

## Results (2026-11-12)

**Built.** `scripts/generate_c_param_rules_s2n.py` reads the policy sources of v1.3.56, v1.4.18,
v1.5.27, v1.6.4, v1.7.13 and the policy-name table of all 120 tags v1.3.0 - v1.7.13, and writes
`s2n_tables_generated.json` (**246 policy names**, 217 with agreed suites) and
`c_rules_s2n.toml` (4 rules: the two `*_set_cipher_preferences`, `s2n_config_new` /
`_new_minimal` = the "default" policy). The other 24 KB decision points carry no crypto
parameter, each with its reason (trust store, verification switches, certificate data, session
tickets): `c_api.NO_PARAMETER`.

**What the checks found:**

- Suite lists begin with list macros (`S2N_TLS13_CLOUDFRONT_CIPHER_SUITES_20200716`, the TLS 1.3
  suites) defined in the same `.c` file; a first parser skipped them and would have reported
  incomplete lists. Macros are now expanded, and any list entry that is not `&name` stops the
  generator.
- `#if EVP_APIS_SUPPORTED ... #else { 0 }`: the x25519 curve has a placeholder in the `#else`
  branch; the real definition is kept.
- **54 dated policy structs changed between releases** (s2n reorders suites, and added PQ groups
  to some AWS policies). Where only the order changed, the list is kept in the newest order; where
  the members differ, that field is dropped for the name.
- Aliases: `default`, `default_tls13`, `default_fips` point at policies with different contents
  across v1.3 - v1.7 -> name only (decision 2); `default_pq` keeps the suites all its targets
  share. Release-only-export narrowing (decision 2) is not implemented: libs2n.so.1 gives no
  family, and per-tag export lists would be needed -- listed as a follow-up.

**1. API coverage:** **27/27** KB decision points (3 with rules, 24 explained).

**2. Ground truth** (`t01` - `t05`; s2n v1.4.18 / v1.5.27 / v1.7.13 against OpenSSL 3.5.0;
x86-64 gcc -O0 / -O2 / stripped, aarch64 clang -O2; 60 binaries, all analysed):

| | expectations | exact | wrong | missed |
|---|--:|--:|--:|--:|
| all | 192 | **192 (100%)** | **0** | 0 |

Including the helper (both callers' policies as candidates), the run-time policy (no value) and
the moving aliases (name only). Spurious values: **0**.

**3. Real programs:** none on Ubuntu 24.04 (s2n-tls is not packaged there). Fedora ships it
(`libs2n.so.1`, mostly through aws-c-io); a Fedora real-program pass is a follow-up, as is
aws-c-io's own cipher-preference enum (decision 4).
