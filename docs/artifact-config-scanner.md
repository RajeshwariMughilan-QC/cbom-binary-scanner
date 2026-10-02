# M4 — Artifact and Configuration Scanner: certs, keystores, crypto policy/app config

Source: `src/cbom_binary_scanner/_internal/artifact_config/`. Finds cryptographic
*material and configuration*, as distinct from cryptographic *code* — X.509 certificates,
PKCS12/JKS keystores and standalone PEM keys (Stage 1), `java.security`/OpenSSL crypto
policy files (Stage 2), and Android Network Security Config / Spring Security / Spring Boot
app config that selects algorithms (Stage 3). This is the evidence-gated prerequisite M8
(the CBOM emitter) was waiting on — see ADR 0006 — and closes correlator rule 3 in a
narrower, real form (see ADR 0008 and `correlator/contradict.py`).

## New `Hypothesis` variants (`evidence.py`)

`CertificateMaterial`, `RelatedCryptoMaterial`, `ProtocolConfig` — fields chosen directly
from the real, vendored CycloneDX 1.7 schema's `certificateProperties`/
`relatedCryptoMaterialProperties`/`protocolProperties` (read this session, not assumed; see
ADR 0008 for the exact confirmed field names). All three share one new producer tier,
`MaterialTier.M4_MATERIAL` — deliberately not `SpecificAlgorithmTier`, since a parsed cert's
expiry date or a policy file's disabled-algorithm directive is a fact read directly off the
artifact, not a ranked algorithm-evidence-basis inference the way N2/N3/call-site tiers are.
`confidence.py`'s table maps it to `Confidence.VERY_HIGH` at every corroboration bucket.
Three sibling builders (`build_certificate_evidence`/`build_related_material_evidence`/
`build_protocol_evidence`) mirror `build_family_evidence`/`build_algorithm_evidence`'s
"typed builder ties tier and hypothesis together" shape.

`hypothesis_name(hypothesis) -> str` is the one place the "grouping name" for any of the
five `Hypothesis` variants is derived (`CertificateMaterial.subject_name`,
`RelatedCryptoMaterial.material_type`, `ProtocolConfig.protocol_type`, or the original two's
`.name`) — `correlator/collapse.py`, `correlator/decompose.py`, and `cbom/compiler.py` all
call this rather than re-deriving their own copy.

## Stage 1 — certificates, keystores, standalone keys

- **`certificates.py`**: `parse_x509_certificate(data) -> CertificateMaterial | None` via
  `cryptography.x509` (tries the real `-----BEGIN CERTIFICATE-----` PEM marker first, falls
  back to DER). `find_standalone_pem_keys(data) -> tuple[RelatedCryptoMaterial, ...]` reuses
  `native/api_markers.py`'s literal-marker-matching mechanism for `-----BEGIN ... KEY-----`
  blocks — an encrypted private key is still reported (`size_bits=None`), never silently
  dropped, since its size can't be read without a password that's never guessed.
- **`keystores.py`**: `parse_pkcs12`/`parse_jks(data, password=None)`. Password-protected
  keystores (every real one this project has built or downloaded) with no supplied password
  degrade to `CoverageFlag.KEYSTORE_PASSWORD_REQUIRED` — the production call site
  (`pipeline.py`, via `scanner.py`) always passes `password=None` since this is an
  unattended, non-interactive scanner with no password-prompt mechanism at all; tests call
  these functions directly with the real password used to build each fixture.
- Both degrade to `CoverageFlag.CRYPTO_LIB_MISSING` when `cryptography`/`pyjks` (the `certs`
  extra) aren't installed, mirroring `ingest/extract.py`'s exact `rpmfile`/`pycdlib` pattern.

## Stage 2 — crypto policy files

- **`java_security.py`**: `parse_java_security_policy(text) -> tuple[ProtocolConfig, ...]`
  reads `jdk.tls.disabledAlgorithms`/`jdk.certpath.disabledAlgorithms` — real Java
  properties-file syntax (backslash-continued lines, comma-separated values), confirmed
  against a real OpenJDK 17 (Eclipse Adoptium/Temurin) distribution's own
  `conf/security/java.security` before coding (see `tests/fixtures/artifact_config/
  java_security_excerpt.txt`'s citation). Up to two `ProtocolConfig` records — one per
  directive actually present — each carrying every disabled entry verbatim in
  `cipher_suites`.
- **`openssl_config.py`**: `parse_openssl_config(text) -> tuple[ProtocolConfig, ...]` reads
  `MinProtocol`/`MaxProtocol`/`CipherString`/`Ciphersuites` from any INI section (real
  deployments use `[ssl_sect]`/`[system_default_sect]`/a custom name interchangeably —
  confirmed against OpenSSL's own upstream `doc/man3/SSL_CONF_cmd.pod`/`doc/man5/config.pod`
  this session, not one hardcoded name). `configparser` is sufficient — no new dependency.

## Stage 3 — app/framework config

- **`android_netsec.py`**: `parse_network_security_config(xml_text) -> tuple[ProtocolConfig
  | RelatedCryptoMaterial, ...]` walks `<base-config>`/`<domain-config
  cleartextTrafficPermitted="...">`, `<trust-anchors><certificates src="...">`, and
  `<pin-set><pin digest="...">` — real elements confirmed against Android's own developer
  documentation this session (three separate real excerpts combined into one fixture, see
  `tests/fixtures/artifact_config/network_security_config.xml`'s citation). Uses
  `defusedxml.ElementTree` — a one-line swap for stdlib `xml.etree.ElementTree` — since this
  is genuinely untrusted input (an APK's bundled config), unlike a developer-controlled file.
- **`spring_config.py`**: `parse_spring_security_xml(xml_text) -> tuple[SpecificAlgorithm,
  ...]` pattern-matches `class="org.springframework.security.crypto.*"` against the real,
  fixed built-in encoder table (`BCryptPasswordEncoder`, the deliberately-weak
  `NoOpPasswordEncoder`, `SCryptPasswordEncoder`, `Pbkdf2PasswordEncoder`,
  `StandardPasswordEncoder`, `PasswordEncoderFactories`/`DelegatingPasswordEncoder`) —
  reusing `SpecificAlgorithm`, since "this app uses `NoOpPasswordEncoder`" is exactly that
  kind of claim, not a new hypothesis type. `parse_spring_boot_ssl_properties(text, *,
  is_yaml) -> tuple[ProtocolConfig, ...]` normalizes the real, fixed `server.ssl.*` property
  set (`protocol`/`enabled-protocols`/`ciphers`/`key-store-type`/`certificate`/
  `certificate-private-key`) across `.properties` and `.yml` — the latter via `pyyaml`'s
  `yaml.safe_load` (never the unsafe loader) behind the same optional-dependency degrade as
  `cryptography`/`pyjks`, surfaced as `CoverageFlag.YAML_LIB_MISSING`.

## The content-sniffing dispatcher (`scanner.py`)

`find_artifact_config(data, filename) -> ArtifactConfigResult` mirrors
`composition/scanner.py`'s role: real content markers decide which parser (if any) applies
— PEM/PKCS8 markers, JKS's real `0xFEEDFEED` magic, PKCS12's real DER `SEQUENCE` + `pkcs-12`
bag OID, `jdk.tls.disabledAlgorithms`/`MinProtocol`/`<network-security-config`/`<beans`+
`org.springframework.security.crypto.` text markers, `server.ssl.` — never trusting a
filename extension as the primary signal. Extension is consulted only to disambiguate
`.properties` vs `.yml` (identical `server.ssl.*` key text either way) and as a last-resort
hint for a bare DER certificate (otherwise indistinguishable from any other DER structure)
or an unmatched-but-plausibly-config-shaped text file
(`CoverageFlag.ARTIFACT_CONFIG_NOT_RECOGNIZED` — an honest "looked, found nothing
conclusive", not silence). `ArtifactConfigResult.source` records which sub-parser actually
fired — consumed by `pipeline.py` for a source-specific `detection_method`, and (for
`"java_security"` specifically) by `correlator/contradict.py`'s rule 3.

## Pipeline wiring (`pipeline.py`)

`analyze_artifact_config(data, artifact_path, containment_chain) -> ArtifactConfigResult`
runs unconditionally inside `_analyze_one_file`, for every extracted file — not gated by
`AnalyzerTarget`, since a `.pem`/`.jks`/config file is exactly the class of file the
magic-byte router's fallback (`UNRECOGNIZED_FORMAT`) drops today (`router.py`'s own
docstring: "every format still gets considered by M4 ... in parallel regardless of what
this router decides"). `_promote_artifact_config_hits` turns the raw findings into real
`EvidenceRecord`s: certificate/material/protocol findings use `MaterialTier.M4_MATERIAL` at
`Confidence.VERY_HIGH`; a Spring encoder finding (`SpecificAlgorithm`) reuses
`SpecificAlgorithmTier.DECLARATION_USAGE`, since the bean's `class` both declares and (once
wired) causes use of that encoder.

## Correlator + CBOM emitter integration

- **`correlator/collapse.py`/`decompose.py`**: both now call the shared `hypothesis_name`
  helper instead of assuming every `Hypothesis` has a bare `.name` attribute.
- **`correlator/contradict.py`** (rule 3, narrow M4-grounded form): `java.security`'s
  disabled-algorithms directive is a real, explicit "this is disabled" fact; if an
  independently-found asset (from M2/M3, never from re-parsing the policy file itself)
  claims that same disabled name is used, its confidence is downgraded one step — never
  removed outright, and never evaluated as a constraint expression (a directive like `"RSA
  keySize < 1024"` only contradicts an asset literally named that exact string). Wired into
  `correlate()` after `constrain_by_library_capability`; `pipeline.py`'s `scan_artifact`
  builds the flat `disabled_directives` tuple by flattening every `"artifact_config:
  java_security"`-tagged `ProtocolConfig` evidence record's `cipher_suites` — deliberately
  not every `ProtocolConfig` generically, since Android netsec/OpenSSL config/Spring Boot
  report a *selected* configuration, not a policy prohibition.
- **`cbom/ir.py`/`compiler.py`/`cyclonedx_16.py`/`cyclonedx_17.py`**: `CbomComponent` gained
  flat `certificate_*`/`related_material_*`/`protocol_*` fields (populated mutually
  exclusively, based on `asset_type`); both CycloneDX adapters emit real
  `certificateProperties`/`relatedCryptoMaterialProperties`/`protocolProperties` blocks,
  schema-validated against the real vendored schemas. One real, confirmed 1.6-vs-1.7
  difference: 1.6's `certificateProperties` has no `serialNumber` field at all (a genuine
  1.7 addition) — the 1.6 adapter omits it, carrying it as a `cbom:`-prefixed custom
  property instead (the same home used for `signatureAlgorithm`/`keyAlgorithm`/
  `keySizeBits`/`selfSigned`, which have no dedicated schema field in either version).

## Development-time differential-testing harness

`corpus/scripts/differential_check.py` — dev/CI-optional tooling, not part of the pytest
gate (mirrors `build_corpus.py`'s own scope). Runs this project's own `scan()` over a real
fixture directory and, where available, the real `cdxgen` CLI and `cbomkit-theia` binary,
diffing component-level findings. See ADR 0008 for what this session's real run against
those two tools actually found.

## See also

- [ADR 0008 — M4 scope, real schema research, `cbomkit-theia`/`cdxgen` findings](decisions/0008-artifact-config-scanner-scope.md)
- [ADR 0006 — M8 CBOM emitter](decisions/0006-cbom-emitter-scope.md) — the certificate/
  protocol/related-crypto-material deferral this phase closes.
- [ADR 0005 — Correlator scope](decisions/0005-correlator-scope.md) — rule 3's original,
  broader deferral; ADR 0008 explains why this phase's form is narrower.

## Server configurations: nginx, Apache httpd, HAProxy, OpenSSH (W4)

Dossier: `docs/research/0009-server-config-surfaces.md`. Sniffed by anchored directive markers
(`^\s*ssl_protocols`, `SSLProtocol`, `ssl-default-bind-*`, `Ciphers`/`KexAlgorithms` plus
other OpenSSH keywords or an `ssh` file name) **before** the OpenSSL-config sniff, because
`ssl_conf_command Ciphersuites` and `SSLOpenSSLConfCmd CipherString` contain its markers.

| File | Module | What is read |
|---|---|---|
| `nginx.conf` | `nginx_config.py` | `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_dhparam`, `ssl_conf_command`; tokenizer + recursive descent; per-`server` effective settings with `http` inheritance; `include` |
| `httpd.conf`, `ssl.conf` | `apache_config.py` | `SSLProtocol` (`all`/`+x`/`-x`/bare), `SSLCipherSuite`, `SSLOpenSSLConfCmd Curves/Groups/DHParameters`, `<VirtualHost>` inheritance, `Include`/`IncludeOptional` |
| `haproxy.cfg` | `haproxy_config.py` | `ssl-default-bind-*`, per-`bind` overrides, `ssl-min-ver`/`ssl-max-ver`, `force-*`/`no-*`, `ssl-dh-param-file`, `tune.ssl.default-dh-param` |
| `sshd_config`, `ssh_config` | `ssh_config.py` | `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, ..., `+`/`-`/`^` prefixes, wildcards, `Protocol`, `Include` |

Output: one `ProtocolConfig` per enabled TLS version and one for the cipher policy (suites,
`disabled_features` for `!x`/`-x`, `weaknesses`), `SpecificAlgorithm` per curve and, for SSH, per
algorithm a name denotes; every configured suite is decomposed into its algorithms exactly as for
`openssl.cnf`. `ProtocolConfig.weaknesses` becomes the `cbom:protocol_weaknesses` property.

Weakness sources: protocol versions by RFC 6176 / 7568 / 8996; suites by the vendored table's
`insecure` rating and ssh-audit's failure text (RC4, DES, 3DES, MD5, plaintext); DH parameters read
from a `dhparam` file in the scan against Mozilla's `dh_param_size` (2048); SSH names by ssh-audit
failures, the IANA key-exchange `OK to Implement` column (RFC 9142) and `HISTORIC` annotations.

Includes (`artifact_config/include_resolver.py`): absolute paths resolve under the scan root, relative
ones under the file's directory, symlinks are followed and the result must stay inside the root;
depth, file count, per-file and total size are bounded and cycles are cut. An include that could
not be honoured is `CONFIG_INCLUDE_UNRESOLVED`; a limit hit is `CONFIG_LIMIT_REACHED` (both coverage
gaps). Malformed or huge input yields what was read, never an exception.
