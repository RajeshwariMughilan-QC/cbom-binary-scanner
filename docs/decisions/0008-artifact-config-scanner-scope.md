# ADR 0008 — M4 artifact/config scanner: certs/keystores/policy config, real schema fields, `cbomkit-theia`/`cdxgen` findings

**Date:** 2026-08-31
**Status:** Accepted

## Decision

M4 (`_internal/artifact_config/`) is a from-scratch, in-Python scanner for cryptographic
*material and configuration* — X.509 certificates, PKCS12/JKS keystores and standalone PEM
keys (Stage 1), `java.security`/OpenSSL crypto policy files (Stage 2), and Android Network
Security Config / Spring Security / Spring Boot app config (Stage 3) — built on
`cryptography` and `pyjks` for the hard ASN.1/keystore-format parsing, the same
"optional-dependency + `CoverageFlag` degrade" pattern already used for `rpmfile`/`pycdlib`/
`zstandard`. This closes the ADR 0006 gap (certificate/protocol/related-crypto-material
CBOM asset types, previously unmodeled because nothing produced the claim) and lets
correlator rule 3 (downgrade on contradiction) be implemented in a real, narrower form than
ADR 0005 originally imagined.

## Why build, not integrate `cbomkit-theia` — and what a real attempt at `cdxgen` actually found

The architecture doc's own suggestion, `cbomkit-theia` (PQCA/Linux Foundation, Apache-2.0,
a Go CLI), was investigated directly: clean on licensing/network/Docker axes (unlike
`cve-bin-tool`'s GPL-3.0-or-later problem — see ADR 0007), but its output is an
already-finished CBOM, not raw findings. Integrating it would bypass this project's actual
value proposition — every producer emits `EvidenceRecord`s into one shared correlator that
scores confidence and corroborates across modules; a finished external CBOM can't
participate in that without being reverse-engineered back into evidence records, which is
more foreign than parsing the files ourselves.

**This session went further than a documentation-only investigation and actually attempted
both tools** (`corpus/scripts/differential_check.py`), with real, sometimes
plan-correcting results:

- **`cdxgen` really did run**, with no Docker at all — `npx --yes @cyclonedx/cdxgen --help`
  resolved and executed directly in this Windows environment (version 12.8.4). Its real
  crypto-detection flag, confirmed via its own `--help` output, is `--include-crypto` — the
  plan's original guess, `--profile cryptography-bom`, does not exist; `--profile` is a
  separate option with a fixed enum (`appsec`/`research`/`operational`/`threat-modeling`/
  `license-compliance`/`generic`/`machine-learning`/`ml`/`deep-learning`/`ml-deep`/
  `ml-tiny`) that has nothing crypto-named in it at all. A real run of
  `cdxgen -t generic --include-crypto` against a directory containing only this project's
  own cert/PKCS12/JKS fixtures (`tests/fixtures/artifact_config/`, no package manifest, no
  source code) produced a CycloneDX document with four components — one per input file —
  but **zero of them carry `cryptoProperties` at all**; confirmed by inspecting the real
  JSON output, not assumed. This is a genuine architecture-mismatch finding, not a tooling
  failure or a misconfiguration: `cdxgen --include-crypto` detects crypto *library
  dependencies* declared in a project manifest (Maven/npm/PyPI/Go modules/etc.) — the same
  software-composition shape `cve-bin-tool` and this project's own M5 both target — not
  loose X.509/PKCS12/JKS files sitting in a directory the way M4 parses them. Confirms the
  ADR 0006/0007 line of reasoning from a different angle: a SCA tool and an
  artifact-material scanner are different problems even when both eventually feed a
  CycloneDX cryptographic-asset schema.
- **`cbomkit-theia` could not actually be run this session**, for concrete, cited reasons
  discovered by trying, not assumed in advance: the project moved from
  `github.com/PQCA/cbomkit-theia` to `github.com/cbomkit/cbomkit-theia` (the old org path
  now redirects — confirmed via the GitHub API's `Moved Permanently` response), and its
  latest release (`v1.1.2`, published 2026-05-13) carries **zero binary release assets** for
  any platform — confirmed via `curl -sL https://api.github.com/repos/PQCA/cbomkit-theia/
  releases/latest`, whose `assets` array is empty. Docker Desktop's CLI is installed in this
  environment, but `docker info`/`docker version` both fail to reach the daemon
  (`dockerDesktopLinuxEngine` pipe not found) — Docker Desktop itself isn't running here, so
  even the container route is unavailable today. `differential_check.py` still calls it
  (`_run_cbomkit_theia`) so a future run on a machine with a running Docker daemon (or a Go
  toolchain to build the binary from source) exercises it for real — this session's own
  invocation genuinely did not execute against a running binary, which is reported honestly
  by the script itself (a `WARNING` naming the exact reason), not silently skipped or
  fabricated.

## The real schema fields this session's design was grounded in

Read directly from the vendored `tests/fixtures/cyclonedx/bom-1.7.schema.json` (and, for
the one real difference found, `bom-1.6.schema.json`) before designing `evidence.py`'s three
new `Hypothesis` variants — not assumed, not paraphrased:

- `certificateProperties`: `subjectName`/`issuerName`/`notValidBefore`/`notValidAfter`/
  `signatureAlgorithmRef` (deprecated, a bom-ref not a string)/`subjectPublicKeyRef`
  (deprecated)/`certificateFormat`/`certificateExtension`(1.6)or`certificateFileExtension`
  (1.7)/`fingerprint`/`certificateState`/`certificateExtensions`/`relatedCryptographicAssets`.
  **`serialNumber` exists only in 1.7** — confirmed by diffing both vendored schemas' real
  property lists directly, not by reading changelog prose. `signatureAlgorithm`/
  `keyAlgorithm`/`keySizeBits`/`selfSigned` (all real, useful facts a parsed certificate
  carries) have **no dedicated field in either version** — carried as `cbom:`-prefixed
  custom properties, the same extension convention ADR 0006 already established for
  migration advice.
- `relatedCryptoMaterialProperties.type`: a real 18-value enum (`private-key`/`public-key`/
  `secret-key`/`key`/`ciphertext`/`signature`/`digest`/`initialization-vector`/`nonce`/
  `seed`/`salt`/`shared-secret`/`tag`/`additional-data`/`password`/`credential`/`token`/
  `other`/`unknown`) — this phase's parsers only ever produce `private-key`/`public-key`/
  `secret-key` (keystore/PEM-key entries) and `digest` (Android netsec pinned-certificate
  hashes), never `unknown` as a default.
- `protocolProperties.type`: a real 14-value enum (`tls`/`ssh`/`ipsec`/`ike`/`sstp`/`wpa`/
  `dtls`/`quic`/`eap-aka`/`eap-aka-prime`/`prins`/`5g-aka`/`other`/`unknown`) — this phase
  only ever emits `"tls"`, the one protocol family every Stage 2/3 config surface actually
  configures. `cipherSuites` is an array of `{name, algorithms, identifiers, tlsGroups}`
  objects; this phase emits only `name` (a free string per the real schema, not
  enum-restricted), since none of the four config formats here resolve a cipher suite to a
  specific algorithm bom-ref.

## Real fixture provenance, honestly per-format

- **Certificates**: a real, current Let's Encrypt R10 intermediate certificate (downloaded
  this session from `https://letsencrypt.org/certs/2024/r10.pem`, freely redistributable) —
  the "has a real CA chain" case — plus a locally-generated self-signed test certificate
  (`openssl req -x509 -newkey rsa:2048 ...`, `openssl` confirmed present on this development
  machine's PATH before falling back to any other strategy) for the `self_signed=True` case.
- **Keystores**: both built with real, locally available tools, confirmed present on this
  machine before falling back to `cryptography`'s own writer APIs (which weren't needed):
  `openssl pkcs12 -export` for the real `.p12`, and Eclipse Adoptium/Temurin JDK 17's own
  `keytool -genkeypair -storetype JKS` for the real `.jks`. Both are genuinely
  password-protected (`testpass123`/`changeit123`), exercising the real "no password
  supplied during an unattended scan" degrade path as well as the real "correct password"
  parse path.
- **`java.security`**: a real excerpt copied verbatim (with real line numbers cited) from a
  real, locally-installed OpenJDK 17.0.16 (Eclipse Adoptium/Temurin) distribution's own
  `conf/security/java.security` — not a hand-written approximation of the format.
- **OpenSSL config**: no real `[ssl_sect]`/`system_default_sect` block existed in this
  machine's own installed `openssl.cnf` (checked directly, not assumed) or in OpenSSL's own
  upstream example config (`apps/openssl.cnf`, fetched and checked) — the real directive
  names (`MinProtocol`/`MaxProtocol`/`CipherString`/`Ciphersuites`) come instead from
  OpenSSL's own upstream reference documentation (`doc/man3/SSL_CONF_cmd.pod`,
  `doc/man5/config.pod`), fetched and read this session, assembled into one real,
  correctly-directive-named fixture.
- **Android Network Security Config**: three separate real excerpts from Android's own
  developer documentation (`developer.android.com/privacy-and-security/security-config`,
  fetched this session), combined into one fixture — real `cleartextTrafficPermitted`,
  `trust-anchors`/`src`, and `pin-set`/`pin digest` examples, each cited to which section of
  the real page it came from.
- **Spring Security XML**: real, fully-qualified built-in encoder class names and the real
  `BCryptPasswordEncoder(16)` strength-overriding constructor form, both confirmed against
  Spring Security's own reference docs (`docs.spring.io/spring-security/reference/features/
  authentication/password-storage.html`, fetched this session) — including the real,
  deliberately-weak `NoOpPasswordEncoder` case ("Prior to Spring Security 5.0, the default
  `PasswordEncoder` was `NoOpPasswordEncoder`, which required plain-text passwords").
- **Spring Boot `server.ssl.*`**: every property key in both the `.properties` and `.yml`
  fixtures is confirmed present, verbatim, in Spring Boot's own real, fetched
  `application-properties` reference table this session (not the `management.server.ssl.*`/
  `spring.rsocket.server.ssl.*`/`spring.grpc.server.ssl.*` variants the same page also
  documents for other embedded contexts — the plain `server.ssl.*` keys only).
- **Negative control**: an ordinary plain-text file with no cert/keystore/config content,
  confirming `find_artifact_config` returns nothing rather than a false positive.

## Correlator rule 3 is narrower than ADR 0005's original envisioning, on purpose

ADR 0005 deferred rule 3 because nothing produced a genuinely *conflicting* claim about the
same finding. M4 supplies one real conflicting-claim shape — a `java.security`
disabled-algorithms directive vs. an independently-found usage claim for that same name —
without needing N5 (structural matching) at all. `contradict_disabled_algorithms` implements
exactly that shape: exact-literal-string matching only (a constraint expression like `"RSA
keySize < 1024"` is never evaluated, only compared verbatim), downgrading confidence by one
step (`confidence.py`'s existing `downgrade`), never removing the asset outright. The
broader, N5-dependent form of rule 3 ADR 0005 originally imagined — a structural finding
contradicting a library-capability fact — still needs N5, which doesn't exist yet; writing
that logic now would be the same over-scoping mistake ADR 0004/0005/0007 all cite as the
reason to wait for real inputs before building against them.

## What stays deferred, and why

Same standard as every prior ADR in this project:

- **`cbomkit-theia`/`cdxgen` as a runtime dependency.** Architectural mismatch (see above) —
  used only as a dev-time differential-testing oracle, and even that only partially
  executable in this session (see above).
- **TLS/cipher-suite live network scanning** (`testssl.sh`/`sslyze` territory) — this
  project only ever analyzes static artifacts.
- **Certificate chain validation / revocation checking.** `self_signed` is a plain
  subject==issuer text comparison, not a signature-chain verification; this project reports
  what a certificate *says* about itself.
- **The general (N5-dependent) form of correlator rule 3** — see above.
- **Other app-config ecosystems beyond Android/Spring** (iOS App Transport Security
  `Info.plist`, Node.js TLS config, Go's `crypto/tls` config-as-code) — real, valid targets,
  but the architecture doc names Android/Spring specifically; a genuinely open-ended list of
  every framework's own config convention is its own follow-up.

## See also

- [0005 — Correlator (M7) scope](0005-correlator-scope.md) — rule 3's original, broader
  deferral, narrowed here.
- [0006 — M8 CBOM emitter scope](0006-cbom-emitter-scope.md) — the certificate/protocol/
  related-crypto-material asset-type deferral this phase closes.
- [0007 — Composition fingerprinting scope](0007-composition-fingerprinting-scope.md) — the
  `cve-bin-tool` build-vs-integrate precedent this ADR's `cbomkit-theia`/`cdxgen` reasoning
  extends.
- `docs/artifact-config-scanner.md` — the module-level reference for `_internal/artifact_config/`.
