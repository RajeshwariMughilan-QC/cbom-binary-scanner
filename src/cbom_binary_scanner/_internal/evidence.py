"""The evidence schema — the typed contract every producer module (Phases 2-5)
emits into and the correlator (Phase 6) consumes from.

Design constraints this module exists to satisfy (see docs/evidence-schema.md
for the full reference and docs/decisions/0002-requirements-audit-of-qdrishti.md
for the requirements this is a superset of):

- No ``dict[str, Any]`` at any boundary — every shape here is a frozen
  dataclass with an explicit ``to_dict()``, never ``dataclasses.asdict``
  reflection, so a field rename can't silently change the wire shape.
- Every coverage/honesty flag QDrishti's binary scanner emits today
  (``CoverageFlag``) and every evidence-basis tier it ranks
  (``FamilyOnlyTier`` / ``SpecificAlgorithmTier``) must be constructible here.
- "Refuse to over-specify" (architecture doc §7, Tier N5) is enforced at the
  type level: ``FamilyOnlyTier`` and ``SpecificAlgorithmTier`` are distinct
  enum types, and only ``build_family_evidence`` / ``build_algorithm_evidence``
  construct records — a family-restricted tier passed to the
  algorithm-claiming builder is a ``mypy --strict`` failure, not a runtime
  check (see ``tests/typing/fixtures/family_only_violation.py``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class CoverageFlag(Enum):
    """Every honesty/coverage signal QDrishti's binary scanner emits today,
    carried forward 1:1 so nothing it can currently say becomes unsayable
    here. New flags are new members, not free strings — see
    docs/evidence-schema.md for "how to add a new coverage flag".
    """

    BINARY_ARTIFACT = "binaryArtifact"
    TRUNCATED = "truncated"
    GO_USAGE_NOT_ANALYZED = "goUsageNotAnalyzed"
    GO_BUILDINFO_STRIPPED = "goBuildInfoStripped"
    GO_STDLIB_FINGERPRINTS = "goStdlibFingerprints"
    # DEPRECATED — no producer emits this any more, and nothing should start.
    # It recorded the M1-era state where `classes.dex` was recognized but had
    # no analyzer. Gap-closure roadmap Phase 1 built one
    # (`managed/dex_resolver.py`, on `androguard`), so a DEX file now routes
    # to `AnalyzerTarget.MANAGED_DEX` and yields real evidence; the honest
    # gap when the optional `android` extra is missing is
    # ANDROID_LIB_MISSING, which is a different and narrower claim.
    #
    # Retained rather than deleted only so that a stored coverage record
    # written by an older build still deserializes to a known member.
    # Emitting it today would assert something false — that DEX analysis was
    # not attempted — so treat it as read-only history.
    DEX_USAGE_NOT_ANALYZED = "dexUsageNotAnalyzed"
    NATIVE_PRESENCE = "nativePresence"
    NATIVE_USAGE_NOT_ANALYZED = "nativeUsageNotAnalyzed"
    LINKED_CRYPTO_LIBRARIES = "linkedCryptoLibraries"
    NATIVE_NO_CRYPTO_RESOLVED = "nativeNoCryptoResolved"
    PACKER = "packer"
    DOTNET_PROVIDED_CATALOG = "dotnetProvidedCatalog"
    DOTNET_NAME_DRIVEN_CRYPTO = "dotnetNameDrivenCrypto"
    OBFUSCATION = "obfuscation"
    UNRESOLVED_CRYPTO_CALLS = "unresolvedCryptoCalls"
    SOURCE_SCAN_ERROR = "sourceScanError"
    EXTRACT_ERROR = "extractError"
    UNRECOGNIZED_FORMAT = "unrecognizedFormat"
    ISO_LIB_MISSING = "isoLibMissing"
    RPM_LIB_MISSING = "rpmLibMissing"
    UNBLOB_LIB_MISSING = "unblobLibMissing"
    UNBLOB_EXTRACTION = "unblobExtraction"
    DEB_ZSTD_UNSUPPORTED = "debZstdUnsupported"
    CONTAINER_IMAGE = "containerImage"
    # Files a higher container layer deleted (whiteout) or replaced: they
    # still ship inside the image tarball but are not in the running
    # filesystem, so they are left out of the findings — and counted here
    # rather than dropped silently.
    LAYER_CONTENT_SUPPRESSED = "layerContentSuppressed"
    NUGET_PACKAGE = "nugetPackage"
    RELEASE_ARCHIVE = "releaseArchive"
    APP_PACKAGE = "appPackage"
    DEB_PACKAGE = "debPackage"
    ISO_IMAGE = "isoImage"
    RPM_PACKAGE = "rpmPackage"
    # Added during the gap-closure pass (protector stop-policy + packer
    # unpack-and-rescan, see _internal/pipeline.py) — not in QDrishti's
    # original flag set, but the same honesty-contract pattern.
    ANALYSIS_BLOCKED = "analysisBlocked"
    PACKER_UNPACK_TOOL_MISSING = "packerUnpackToolMissing"
    MANAGED_NOT_YET_ANALYZED = "managedNotYetAnalyzed"
    # Added during Phase 5 (managed-code resolver, see
    # docs/decisions/0004-managed-code-resolver-evidence.md) — the managed-
    # code analogue of NATIVE_NO_CRYPTO_RESOLVED: the class was parsed and
    # walked, nothing crypto-relevant found, as distinct from not-yet-analyzed.
    MANAGED_NO_CRYPTO_RESOLVED = "managedNoCryptoResolved"
    # Phase 5 Step 4/6: a class declares a `native` method and calls
    # `System.loadLibrary`/`System.load`, but no sibling in the same
    # containment unit matches the (resolved-or-not) expected library name —
    # the native implementation is genuinely unreachable from here (loaded
    # from elsewhere at runtime, or the resolver couldn't name it at all).
    NATIVE_DELEGATION_LIBRARY_NOT_FOUND = "nativeDelegationLibraryNotFound"
    # Phase 6 (correlator, rule 4 — the JVM-native bridge): the opposite,
    # positive case — a `native` method's expected library WAS found among
    # this containment unit's siblings. `detail` carries both the
    # delegating class name and the matched sibling's containment path, so
    # the correlator can find the matching M3 evidence and link the two
    # sides explicitly (`corroborating_evidence_ids`), not just confirm the
    # library got scanned.
    NATIVE_DELEGATION_RESOLVED = "nativeDelegationResolved"
    # A `.class` file routed as MANAGED_JVM whose bytes didn't parse as a
    # well-formed classfile — an honest per-file gap, not a silent skip.
    MANAGED_CLASS_PARSE_FAILED = "managedClassParseFailed"
    # M5 (composition/library fingerprinting, `_internal/composition/`): a
    # third-party crypto library was identified with a real version string
    # (either a full banner literal, or a bare semver corroborated by a
    # symbol hit — see scanner.py) — the strong case, distinct from the
    # weaker one below.
    LIBRARY_FINGERPRINT_RESOLVED = "libraryFingerprintResolved"
    # A library's presence was confirmed only by a symbol marker, with no
    # version string found or attributable — honestly weaker than the flag
    # above, never conflated with it (mirrors N2/N3's own tiered honesty).
    LIBRARY_PRESENCE_VERSION_UNKNOWN = "libraryPresenceVersionUnknown"
    # Names whose only evidence is an entry in a compiled-in OID table (OpenSSL
    # carries ~70 such as `c2pnb163v1`, `rsa-md2`): the library can *name* them,
    # nothing shows it implements them. Recorded with `finding_type =
    # COMPILED_IN_TABLE` and kept out of the asset list; `detail` lists them.
    COMPILED_IN_OID_TABLE = "compiledInOidTable"
    # M4 (`_internal/artifact_config/`): a file was recognized as a
    # cert/keystore-shaped blob (a PEM/DER marker, JKS magic, a PKCS12 SEQUENCE)
    # but the underlying library couldn't parse it — malformed input, not a
    # crash, same "recognized, not yet analyzable" honesty as
    # MANAGED_CLASS_PARSE_FAILED.
    CERT_PARSE_FAILED = "certParseFailed"
    # A keystore (`.jks`/`.p12`) is password-protected and no password was
    # supplied — never guessed, never a hardcoded empty-password attempt
    # against untrusted input.
    KEYSTORE_PASSWORD_REQUIRED = "keystorePasswordRequired"  # noqa: S105 — a flag name, not a secret
    # The keystore opened with a published default password ("changeit", or
    # empty): its contents are reported, and so is the weak protection.
    KEYSTORE_DEFAULT_PASSWORD = "keystoreDefaultPassword"  # noqa: S105 — a flag name
    # The optional `cryptography`/`pyjks` dependency (the `certs` extra)
    # isn't installed — same degrade pattern as RPM_LIB_MISSING/ISO_LIB_MISSING.
    CRYPTO_LIB_MISSING = "cryptoLibMissing"
    # The optional `pyyaml` dependency isn't installed — a Spring Boot
    # `.yml` TLS config file is recognized as YAML-shaped but not parsed.
    YAML_LIB_MISSING = "yamlLibMissing"
    # `artifact_config/scanner.py`'s content-sniff found the file plausibly
    # config-shaped text but none of the known formats matched — an honest
    # "looked, found nothing conclusive" flag, not silence.
    ARTIFACT_CONFIG_NOT_RECOGNIZED = "artifactConfigNotRecognized"
    # A server configuration (nginx, httpd, sshd, ...) names an `include` the scan
    # could not honour: the file is not in the scan, is outside the scan root and
    # was refused, forms a cycle, or is too large to read. The TLS/SSH settings it
    # would have contributed are missing from the inventory.
    CONFIG_INCLUDE_UNRESOLVED = "configIncludeUnresolved"
    # A depth or file-count limit ended include expansion early.
    CONFIG_LIMIT_REACHED = "configLimitReached"
    # Gap-closure roadmap Phase 1: the optional `androguard` dependency (the
    # `android` extra) isn't installed — a `classes.dex` is recognized and
    # routed to `AnalyzerTarget.MANAGED_DEX` but cannot actually be analyzed
    # without it. Same degrade pattern as CRYPTO_LIB_MISSING/RPM_LIB_MISSING.
    ANDROID_LIB_MISSING = "androidLibMissing"
    # Gap-closure roadmap Phase 2: the optional `lief` dependency (the
    # `macho` extra) isn't installed — a Mach-O binary still gets N2
    # hardware-instruction/API-marker evidence (both format-agnostic), but
    # its linked-library/imported-symbol extraction (native/macho.py)
    # cannot run without it. Same degrade pattern as ANDROID_LIB_MISSING.
    MACHO_LIB_MISSING = "machoLibMissing"
    # The optional `capstone` dependency (the `disasm` extra) isn't installed,
    # so N3c — constants carried as instruction operands, which is how a
    # compiler emits MD5/SHA-1/SHA-2 initial values and round constants — did
    # not run on native code. Contiguous-table constants (N3) still did.
    DISASM_LIB_MISSING = "disasmLibMissing"
    # Phase 9 (M6 dynamic analysis, docs/decisions/0009-m6-dynamic-analysis-kickoff.md).
    # The feasibility gate (M6.0) skipped this target outright — e.g. a bare
    # `.so`/`.dll` with nothing to call it, or firmware needing unknown
    # hardware. Distinct from the two flags below: this is "not feasible in
    # principle", not "blocked by this host".
    DYNAMIC_NOT_ATTEMPTED = "dynamicNotAttempted"
    # The gate would attempt this target, but the host lacks the privilege
    # eBPF needs (CAP_BPF/root, or an unsupported kernel) and the target
    # doesn't qualify for the Frida fallback either — see
    # docs/spikes/0001-ecapture-fork-spike.md and the collector-matrix
    # decision to keep eBPF primary on Linux for its offset resolution.
    DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE = "dynamicBlockedByHostPrivilege"
    # The target is statically linked (per M3's own static evidence) and
    # eBPF is unavailable on this host — Frida cannot cheaply reach a
    # statically-linked, stripped crypto library the way eCapture's
    # offset-resolution can, so this is reported as a coverage gap rather
    # than silently falling back and claiming parity it doesn't have.
    DYNAMIC_STATIC_LINK_REQUIRES_EBPF = "dynamicStaticLinkRequiresEbpf"
    # The gate attempted this target but the collector could not attach
    # (process exited before injection, permission denied at attach time,
    # incompatible library version with no matching offset table, ...).
    DYNAMIC_ATTACH_FAILED = "dynamicAttachFailed"
    # The orchestrator killed the run on its wall-clock budget rather than
    # the target exiting on its own — the resulting coverage is genuinely
    # partial, and must never be indistinguishable from a run that finished
    # cleanly with naturally low coverage (Phase 0 acceptance gate).
    DYNAMIC_TIMEOUT_TRUNCATED = "dynamicTimeoutTruncated"
    # The collector agent (a Frida script, an eBPF loader, the CLR profiler
    # host process) crashed mid-run — distinct from a clean detach or a
    # timeout, since it means whatever events were in flight at crash time
    # may be incomplete or lost, not just curtailed.
    DYNAMIC_AGENT_CRASHED = "dynamicAgentCrashed"
    # The bounded event channel (Phase 0) dropped events rather than
    # blocking or growing unbounded — mirrors the honesty-contract fix this
    # project already applied to `resolver.py`'s silent 4,000-call cap
    # (cbom-scanner-development-context.md §2.1): a cap without a coverage
    # flag is a silent-failure risk, never repeat that pattern here.
    DYNAMIC_EVENT_DROPPED = "dynamicEventDropped"
    # The workload itself launched but did not exit cleanly (non-zero exit,
    # killed by a signal), so whatever it was meant to exercise may never
    # have been reached. Emitted at the integration seam (`observe()`), not
    # by `coverage.coverage_flags_for`, which reports only gaps in the run's
    # *mechanics* and deliberately leaves `workload_succeeded` as a fact for
    # its caller (ADR 0009, "Open acceptance criterion"). Without this flag a
    # workload that died at `execve` would yield zero events and zero flags,
    # which reads as "observed, nothing found" — the exact silent-failure
    # shape the honesty contract exists to prevent. Not emitted when the run
    # was truncated on budget: `DYNAMIC_TIMEOUT_TRUNCATED` already states
    # that cause, and a second flag would double-count one outcome.
    DYNAMIC_WORKLOAD_FAILED = "dynamicWorkloadFailed"
    # The run was spawn-gated (so the agent was in place before the target's
    # first instruction) but the CPU/memory/process limits the OS
    # orchestrators impose were unavailable: frida spawned the process, and
    # `setrlimit` cannot be attached to one that already exists. A trade the
    # caller made by asking for a device run on a non-Windows host — on
    # Windows a job object is applied while the target is still gated, so
    # nothing is given up and this is not emitted. Recorded because "ran
    # under limits" and "ran without them" must never look the same.
    DYNAMIC_SANDBOX_LIMITS_UNAVAILABLE = "dynamicSandboxLimitsUnavailable"
    # JCA hooks were requested for a JVM or Android target, but the agent
    # found no Java VM it could reach — `Java.available` false, or the
    # bridge could not enter the runtime. The managed half of the
    # observation did not happen, so a target reporting this observed only
    # whatever its *native* libraries did. Distinct from silence: an app
    # that ran no managed crypto and an app whose runtime was never entered
    # are different findings.
    DYNAMIC_JAVA_BRIDGE_UNAVAILABLE = "dynamicJavaBridgeUnavailable"


# Every flag is exactly one of these two — `tests/_internal/test_evidence.py`
# fails on a flag in neither, so a new member must be classified when added.
#
# A *gap* means some input was not analysed, or its analysis stopped short:
# the inventory is known to be incomplete. Its presence is what makes a CBOM's
# `compositions[].aggregate` "incomplete" rather than "unknown" (a static scan
# never proves "complete"). An *informational* flag describes the input or
# states the analysis's fixed scope — `*_USAGE_NOT_ANALYZED` says reachability
# was out of scope, not that the presence inventory has a hole.
COVERAGE_GAPS: frozenset[CoverageFlag] = frozenset(
    {
        CoverageFlag.TRUNCATED,
        CoverageFlag.GO_BUILDINFO_STRIPPED,
        CoverageFlag.DEX_USAGE_NOT_ANALYZED,
        CoverageFlag.PACKER,
        CoverageFlag.OBFUSCATION,
        CoverageFlag.UNRESOLVED_CRYPTO_CALLS,
        CoverageFlag.SOURCE_SCAN_ERROR,
        CoverageFlag.EXTRACT_ERROR,
        CoverageFlag.UNRECOGNIZED_FORMAT,
        CoverageFlag.ISO_LIB_MISSING,
        CoverageFlag.RPM_LIB_MISSING,
        CoverageFlag.UNBLOB_LIB_MISSING,
        CoverageFlag.DEB_ZSTD_UNSUPPORTED,
        CoverageFlag.ANALYSIS_BLOCKED,
        CoverageFlag.PACKER_UNPACK_TOOL_MISSING,
        CoverageFlag.MANAGED_NOT_YET_ANALYZED,
        CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND,
        CoverageFlag.MANAGED_CLASS_PARSE_FAILED,
        CoverageFlag.CERT_PARSE_FAILED,
        CoverageFlag.KEYSTORE_PASSWORD_REQUIRED,
        CoverageFlag.CRYPTO_LIB_MISSING,
        CoverageFlag.YAML_LIB_MISSING,
        CoverageFlag.ARTIFACT_CONFIG_NOT_RECOGNIZED,
        CoverageFlag.CONFIG_INCLUDE_UNRESOLVED,
        CoverageFlag.CONFIG_LIMIT_REACHED,
        CoverageFlag.ANDROID_LIB_MISSING,
        CoverageFlag.MACHO_LIB_MISSING,
        CoverageFlag.DISASM_LIB_MISSING,
        CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
        CoverageFlag.DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE,
        CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF,
        CoverageFlag.DYNAMIC_ATTACH_FAILED,
        CoverageFlag.DYNAMIC_TIMEOUT_TRUNCATED,
        CoverageFlag.DYNAMIC_AGENT_CRASHED,
        CoverageFlag.DYNAMIC_EVENT_DROPPED,
        CoverageFlag.DYNAMIC_WORKLOAD_FAILED,
        CoverageFlag.DYNAMIC_JAVA_BRIDGE_UNAVAILABLE,
    }
)
# `EvidenceRecord.finding_type` of an OID-table entry no other tier corroborates.
COMPILED_IN_TABLE = "compiledInTable"

COVERAGE_INFORMATIONAL: frozenset[CoverageFlag] = frozenset(
    {
        CoverageFlag.BINARY_ARTIFACT,
        CoverageFlag.GO_USAGE_NOT_ANALYZED,
        CoverageFlag.GO_STDLIB_FINGERPRINTS,
        CoverageFlag.NATIVE_PRESENCE,
        CoverageFlag.NATIVE_USAGE_NOT_ANALYZED,
        CoverageFlag.LINKED_CRYPTO_LIBRARIES,
        CoverageFlag.NATIVE_NO_CRYPTO_RESOLVED,
        CoverageFlag.DOTNET_PROVIDED_CATALOG,
        CoverageFlag.DOTNET_NAME_DRIVEN_CRYPTO,
        CoverageFlag.UNBLOB_EXTRACTION,
        CoverageFlag.CONTAINER_IMAGE,
        CoverageFlag.LAYER_CONTENT_SUPPRESSED,
        CoverageFlag.NUGET_PACKAGE,
        CoverageFlag.RELEASE_ARCHIVE,
        CoverageFlag.APP_PACKAGE,
        CoverageFlag.DEB_PACKAGE,
        CoverageFlag.ISO_IMAGE,
        CoverageFlag.RPM_PACKAGE,
        CoverageFlag.MANAGED_NO_CRYPTO_RESOLVED,
        CoverageFlag.NATIVE_DELEGATION_RESOLVED,
        CoverageFlag.LIBRARY_FINGERPRINT_RESOLVED,
        CoverageFlag.LIBRARY_PRESENCE_VERSION_UNKNOWN,
        CoverageFlag.COMPILED_IN_OID_TABLE,
        CoverageFlag.KEYSTORE_DEFAULT_PASSWORD,
        CoverageFlag.DYNAMIC_SANDBOX_LIMITS_UNAVAILABLE,
    }
)


@dataclass(frozen=True)
class CoverageRecord:
    """A single coverage flag firing, with an optional human-readable detail
    (QDrishti's flags sometimes carry a value, e.g. a comma-joined library
    list, or a truncated error message — ``detail`` preserves that)."""

    flag: CoverageFlag
    detail: str | None = None

    def to_dict(self) -> dict[str, str]:
        return {"flag": self.flag.value, "detail": self.detail or ""}


class FamilyOnlyTier(Enum):
    """Producer tiers whose output is schema-restricted to a family-level
    hypothesis, never a specific algorithm name.

    Currently just N5 (architecture doc §7, Tier N5): CAST/ARIA/SM4 reliably
    misidentify as AES under structural matching alone (a published,
    documented failure mode — see cbom-scanner-development-context.md §3),
    so this tier may never claim a specific algorithm, by construction.
    """

    N5_STRUCTURAL = "n5_structural"
    # Phase 5 Step 3 (docs/decisions/0001-phase-plan.md's plan): a
    # `Class.forName(...)`-style reflective load whose class-name argument
    # isn't resolvable even after the Step 2 chase. We genuinely don't know
    # what got loaded, so the honest ceiling is "reflection happened here,
    # possibly crypto-relevant" — never a specific algorithm name, and never
    # silence (a reflective crypto call going undetected reads as "no crypto
    # here", a false negative dressed up as a clean scan).
    REFLECTION_UNVERIFIED = "reflection_unverified"


class SpecificAlgorithmTier(Enum):
    """Producer tiers permitted to claim a specific algorithm.

    The first six preserve QDrishti's evidence-basis ranking exactly
    (docs/decisions/0002-requirements-audit-of-qdrishti.md):
    call-site(4) > declaration+usage(3) > declaration+textual-reference(2) >
    declaration-only(1), plus library-declared and reached-via-abstraction
    held outside that rank order. The rest are native tiers (architecture
    doc §7) and the dynamic tier (§10), for later phases to use.
    """

    # Managed-code (JVM/.NET) evidence bases.
    CALL_SITE = "call_site"
    DECLARATION_USAGE = "declaration_usage"
    DECLARATION_TEXTUAL_REFERENCE = "declaration_textual_reference"
    DECLARATION_ONLY = "declaration_only"
    LIBRARY_DECLARED = "library_declared"
    REACHED_VIA_ABSTRACTION = "reached_via_abstraction"
    # Native tiers (Phase 3+).
    N2_METADATA = "n2_metadata"
    N3_CONSTANTS = "n3_constants"
    N3B_BIGNUM = "n3b_bignum"
    N3C_INSTRUCTION_CONSTANTS = "n3c_instruction_constants"
    N4_HEURISTIC = "n4_heuristic"
    N6_BEHAVIORAL = "n6_behavioral"
    # Dynamic (M6, deferred — see docs/decisions/0001-phase-plan.md).
    RUNTIME_OBSERVED = "runtime_observed"


class MaterialTier(Enum):
    """M4 (`_internal/artifact_config/`)'s producer tier — a distinct enum
    from `SpecificAlgorithmTier` on purpose: a parsed certificate's expiry
    date, a keystore entry's key size, or a policy file's disabled-protocol
    directive is a fact read directly off the artifact, not a ranked
    algorithm-evidence-basis inference the way N2/N3/call-site tiers are.
    Only one member exists (`M4_MATERIAL`) — every M4 producer shares it, per
    the plan's "a new, single ProducerTier member" design."""

    M4_MATERIAL = "m4_material"


ProducerTier = FamilyOnlyTier | SpecificAlgorithmTier | MaterialTier


class EvidenceType(Enum):
    """The coarse category a piece of evidence belongs to — deliberately just
    the three values the correlator's own rules (architecture doc §11) are
    stated in terms of, not a duplicate of ``ProducerTier``'s finer grain:

    - ``runtime-observed`` outranks every static evidence type, always.
    - ``ml-heuristic`` may never be the sole basis for a finding (prototype
      bias — cbom-scanner-development-context.md §3/§5); it is not currently
      produced by any built module and exists so that invariant is
      expressible once one is.
    """

    STATIC = "static"
    RUNTIME_OBSERVED = "runtime-observed"
    ML_HEURISTIC = "ml-heuristic"


class Confidence(Enum):
    """A confidence level from the Phase 1 transparent rule table
    (``confidence.py``) — never a raw float. Ordered so comparison operators
    (via ``ORDER.index``) work for "escalate/downgrade" correlator logic."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    VERY_HIGH = "very_high"


CONFIDENCE_ORDER: tuple[Confidence, ...] = (
    Confidence.NONE,
    Confidence.LOW,
    Confidence.MEDIUM,
    Confidence.HIGH,
    Confidence.VERY_HIGH,
)


class InvokedStatus(Enum):
    """Dynamic-analysis observation status (architecture doc §10). Never used
    to downgrade a static finding — ``UNOBSERVED`` is annotation only."""

    OBSERVED = "observed"
    UNOBSERVED = "unobserved"
    UNKNOWN = "unknown"


class ReachabilityStatus(Enum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Reachability:
    status: ReachabilityStatus = ReachabilityStatus.UNKNOWN
    confidence: Confidence = Confidence.NONE

    def to_dict(self) -> dict[str, str]:
        return {"status": self.status.value, "confidence": self.confidence.value}


@dataclass(frozen=True)
class Location:
    """Where a finding was made. Fields are all optional and independently
    meaningful depending on producer: ``file``/``line`` for bytecode and
    source, ``offset`` for archive-relative byte offsets, ``function``/
    ``address`` for native/disassembled code."""

    file: str | None = None
    line: int | None = None
    offset: int | None = None
    function: str | None = None
    address: int | None = None
    referenced_by: tuple[str, ...] = ()
    """Functions that reference this datum, from relocations (Phase L3).

    A constant table is not *in* a function, so `function` names the table and
    this names its users: `DES_SPtrans` referenced by `DES_encrypt1`. That
    pairing is the migration answer for the whole constant-scanning tier, which
    is the great majority of findings. Empty when nothing references it, which
    for a static archive is itself informative — a table no code points at is a
    candidate for dead data."""

    section: str | None = None
    """Container section the offset falls in (`.text`, `.rodata`). Phase L1.
    Distinguishes a constant sitting in read-only data from one in a writable
    section, which is a different security statement, and is the frame an
    archive member's own symbols and relocations are expressed in."""

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "offset": self.offset,
            "function": self.function,
            "address": self.address,
            "section": self.section,
            "referenced_by": list(self.referenced_by),
        }


@dataclass(frozen=True)
class CryptoParameters:
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    hash_algorithm: str | None = None
    oid: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "key_size": self.key_size,
            "curve": self.curve,
            "mode": self.mode,
            "padding": self.padding,
            "hash_algorithm": self.hash_algorithm,
            "oid": self.oid,
        }


@dataclass(frozen=True)
class ProvidedBy:
    """QDrishti's "library-declared" provenance fields (``provided_by_*``) —
    which library/ecosystem/version makes this algorithm available, as
    distinct from whether the artifact actually calls it."""

    name: str
    ecosystem: str
    version: str = ""
    purl: str = ""
    scope: str = "direct"

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "ecosystem": self.ecosystem,
            "version": self.version,
            "purl": self.purl,
            "scope": self.scope,
        }


@dataclass(frozen=True)
class AlgorithmFamily:
    """A family-level hypothesis — e.g. "SPN-like block cipher, 128-bit
    block" — used when evidence supports only this much (architecture §7,
    Tier N5) and asserting more would be dishonest."""

    name: str
    block_size_bits: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {"kind": "family", "name": self.name, "block_size_bits": self.block_size_bits}


@dataclass(frozen=True)
class SpecificAlgorithm:
    """A specific algorithm hypothesis, ideally referencing a canonical ID
    from the CycloneDX Cryptography Registry (Phase 4) rather than a free
    string, though the registry integration lands later."""

    name: str
    registry_ref: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {"kind": "algorithm", "name": self.name, "registry_ref": self.registry_ref}


@dataclass(frozen=True)
class CertificateMaterial:
    """An X.509 certificate claim (M4) — fields chosen directly from the
    real, vendored CycloneDX 1.7 schema's `certificateProperties`
    (`tests/fixtures/cyclonedx/bom-1.7.schema.json`, read before this was
    designed, not assumed): `subjectName`/`issuerName`/`notValidBefore`/
    `notValidAfter` map 1:1; `serial_number` maps to `serialNumber` (a real
    1.6->1.7 schema addition — 1.6's `certificateProperties` has no
    `serialNumber` field at all, so the 1.6 CycloneDX adapter omits it).
    `signature_algorithm`/`key_algorithm`/`key_size_bits`/`self_signed` have
    no dedicated schema field (the schema's own `signatureAlgorithmRef` is a
    deprecated bom-ref, not a plain string) — the CBOM emitter carries them
    as `cbom:`-prefixed custom properties, the same extension convention
    already used for migration advice."""

    subject_name: str
    issuer_name: str
    serial_number: str | None = None
    not_valid_before: str | None = None  # ISO-8601, schema's own format
    not_valid_after: str | None = None
    signature_algorithm: str | None = None  # e.g. "sha256WithRSAEncryption"
    key_algorithm: str | None = None  # e.g. "RSA", "EC"
    key_size_bits: int | None = None
    self_signed: bool | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": "certificate",
            "subject_name": self.subject_name,
            "issuer_name": self.issuer_name,
            "serial_number": self.serial_number,
            "not_valid_before": self.not_valid_before,
            "not_valid_after": self.not_valid_after,
            "signature_algorithm": self.signature_algorithm,
            "key_algorithm": self.key_algorithm,
            "key_size_bits": self.key_size_bits,
            "self_signed": self.self_signed,
        }


@dataclass(frozen=True)
class RelatedCryptoMaterial:
    """A keystore/standalone-key claim (M4) — `material_type` mirrors the
    real, vendored CycloneDX schema's `relatedCryptoMaterialType` enum
    exactly (`private-key`/`public-key`/`secret-key`/... — 18 values plus
    `unknown`), but a parser built by this phase only ever produces the
    subset it can actually determine from a keystore entry or a standalone
    PEM block (`private-key`/`public-key`/`secret-key`) — never `unknown` as
    a default, since that's the schema's own honest-gap value, used only
    when a keystore entry's type genuinely can't be determined."""

    material_type: str
    size_bits: int | None = None
    format: str | None = None  # "PEM" | "DER" | "JKS" | "PKCS12"

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": "related_crypto_material",
            "material_type": self.material_type,
            "size_bits": self.size_bits,
            "format": self.format,
        }


@dataclass(frozen=True)
class ProtocolConfig:
    """A TLS/protocol-config claim (M4) — `protocol_type` mirrors the real
    `protocolProperties.type` enum (`tls`/`ssh`/`ipsec`/... — this phase only
    ever emits `"tls"`, the one config surface (java.security, OpenSSL
    config, Android Network Security Config, Spring Boot `server.ssl.*`)
    this phase actually parses)."""

    protocol_type: str
    version: str | None = None  # e.g. "1.0", "1.2", "1.3"
    cipher_suites: tuple[str, ...] = ()

    disabled_features: tuple[str, ...] = ()
    """Algorithms or protocol features this configuration **turns off**.

    Every other `Hypothesis` variant asserts that something is *present*. Some
    of the most decision-relevant facts about an artifact are the opposite:
    a Go binary built with `tlsmlkem=0` states that post-quantum key exchange
    is disabled, which is precisely the question a migration programme is
    asking. Naming it as a present `SpecificAlgorithm("ml-kem")` would report
    the exact inverse of the truth, and dropping it loses the finding — so
    absence gets its own field rather than being forced into a presence shape.

    CycloneDX has no native representation for this, checked against the
    vendored 1.7 schema rather than assumed: `protocolProperties` is
    `additionalProperties: false` and offers only `type`, `version`,
    `cipherSuites`, `ikev2TransformTypes`, `cryptoRefArray` and
    `relatedCryptographicAssets` — all of which describe what a protocol
    *has*. So enabled suites map to `cipherSuites` and these map to a
    `cbom:`-prefixed `component.properties` entry, the documented extension
    point ADR 0006 already established for facts the spec has no field for.
    """

    weaknesses: tuple[str, ...] = ()
    """What is wrong with what this configuration **enables**, each as a short
    `kind:subject (source)` string: `protocol:TLSv1.0 (RFC 8996)`,
    `cipher:RC4-MD5 (rated insecure)`, `ssh-kex:diffie-hellman-group1-sha1
    (ssh-audit: FAIL_1024BIT_MODULUS)`. The opposite of `disabled_features`, and
    carried the same way, as a `cbom:` property; the source in the string is
    what makes a flag checkable rather than an opinion."""

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": "protocol",
            "protocol_type": self.protocol_type,
            "version": self.version,
            "cipher_suites": list(self.cipher_suites),
            "disabled_features": list(self.disabled_features),
            "weaknesses": list(self.weaknesses),
        }


Hypothesis = (
    AlgorithmFamily
    | SpecificAlgorithm
    | CertificateMaterial
    | RelatedCryptoMaterial
    | ProtocolConfig
)


def hypothesis_name(hypothesis: Hypothesis) -> str:
    """The name-equivalent for any `Hypothesis` variant — `AlgorithmFamily`/
    `SpecificAlgorithm.name` for the original two, and the natural
    name-equivalent field for each of M4's three additions
    (`CertificateMaterial.subject_name`, `RelatedCryptoMaterial.material_type`,
    `ProtocolConfig.protocol_type`). The one place this mapping lives —
    `correlator/collapse.py`, `correlator/decompose.py`, and `cbom/compiler.py`
    all call this rather than re-deriving their own copy."""
    if isinstance(hypothesis, CertificateMaterial):
        return hypothesis.subject_name
    if isinstance(hypothesis, RelatedCryptoMaterial):
        return hypothesis.material_type
    if isinstance(hypothesis, ProtocolConfig):
        # Not just `protocol_type`. That collapsed every TLS finding in a scan
        # into one asset, because `correlator/collapse.py` keys assets on
        # (type, name): a build that re-enables 3DES and one that disables
        # post-quantum key exchange both reduced to "tls", and only the first
        # record's hypothesis survived. Distinct configurations are distinct
        # assets, so the identity has to carry what makes them distinct.
        parts = [hypothesis.protocol_type]
        if hypothesis.version:
            parts.append(hypothesis.version)
        if hypothesis.cipher_suites:
            parts.append("+" + ",".join(sorted(hypothesis.cipher_suites)))
        if hypothesis.disabled_features:
            parts.append("-" + ",".join(sorted(hypothesis.disabled_features)))
        if hypothesis.weaknesses:
            parts.append("!" + ",".join(sorted(hypothesis.weaknesses)))
        return " ".join(parts)
    return hypothesis.name


@dataclass(frozen=True)
class EvidenceRecord:
    """A single piece of evidence about cryptography in an artifact.

    Do not construct this directly from producer code — use
    :func:`build_family_evidence` or :func:`build_algorithm_evidence`, which
    tie ``producer_tier`` and ``hypothesis`` together correctly at the type
    level. Direct construction stays available for the correlator (Phase 6),
    which legitimately needs to build derived records (e.g. a downgraded
    copy of an existing one), and for tests.
    """

    evidence_id: str
    artifact_path: str
    containment_chain: tuple[str, ...]
    location: Location
    hypothesis: Hypothesis
    evidence_type: EvidenceType
    producer_module: str
    producer_tier: ProducerTier
    confidence: Confidence
    operation: str | None = None
    parameters: CryptoParameters = field(default_factory=CryptoParameters)
    corroborating_evidence_ids: tuple[str, ...] = ()
    reachability: Reachability = field(default_factory=Reachability)
    invoked: InvokedStatus = InvokedStatus.UNKNOWN
    known_limitations: tuple[CoverageFlag, ...] = ()
    disassembly_confidence: Confidence | None = None
    analysis_completeness: Confidence | None = None
    code_snippet: str | None = None
    finding_type: str | None = None
    detection_method: str | None = None
    library: str | None = None
    provider_internal: bool = False
    observed_provider: str | None = None
    provided_by: ProvidedBy | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "evidence_id": self.evidence_id,
            "artifact_path": self.artifact_path,
            "containment_chain": list(self.containment_chain),
            "location": self.location.to_dict(),
            "hypothesis": self.hypothesis.to_dict(),
            "evidence_type": self.evidence_type.value,
            "producer_module": self.producer_module,
            "producer_tier": self.producer_tier.value,
            "confidence": self.confidence.value,
            "operation": self.operation,
            "parameters": self.parameters.to_dict(),
            "corroborating_evidence_ids": list(self.corroborating_evidence_ids),
            "reachability": self.reachability.to_dict(),
            "invoked": self.invoked.value,
            "known_limitations": [f.value for f in self.known_limitations],
            "disassembly_confidence": (
                self.disassembly_confidence.value if self.disassembly_confidence else None
            ),
            "analysis_completeness": (
                self.analysis_completeness.value if self.analysis_completeness else None
            ),
            "code_snippet": self.code_snippet,
            "finding_type": self.finding_type,
            "detection_method": self.detection_method,
            "library": self.library,
            "provider_internal": self.provider_internal,
            "observed_provider": self.observed_provider,
            "provided_by": self.provided_by.to_dict() if self.provided_by else None,
        }


# Frozen (hence safe as shared defaults) — module-level singletons rather
# than calling the constructor in each signature below (ruff B008).
_DEFAULT_PARAMETERS = CryptoParameters()
_DEFAULT_REACHABILITY = Reachability()


def build_family_evidence(
    *,
    evidence_id: str,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    location: Location,
    family: AlgorithmFamily,
    producer_module: str,
    producer_tier: FamilyOnlyTier,
    confidence: Confidence,
    operation: str | None = None,
    parameters: CryptoParameters = _DEFAULT_PARAMETERS,
    corroborating_evidence_ids: tuple[str, ...] = (),
    reachability: Reachability = _DEFAULT_REACHABILITY,
    invoked: InvokedStatus = InvokedStatus.UNKNOWN,
    known_limitations: tuple[CoverageFlag, ...] = (),
    disassembly_confidence: Confidence | None = None,
    analysis_completeness: Confidence | None = None,
    code_snippet: str | None = None,
    finding_type: str | None = None,
    detection_method: str | None = None,
    library: str | None = None,
    provider_internal: bool = False,
    observed_provider: str | None = None,
    provided_by: ProvidedBy | None = None,
) -> EvidenceRecord:
    """The only way family-restricted producer code (currently just N5) can
    construct an ``EvidenceRecord`` — ``producer_tier`` is typed
    ``FamilyOnlyTier``, so passing a ``SpecificAlgorithmTier`` here is a
    ``mypy --strict`` error, not a runtime check."""
    return EvidenceRecord(
        evidence_id=evidence_id,
        artifact_path=artifact_path,
        containment_chain=containment_chain,
        location=location,
        hypothesis=family,
        evidence_type=EvidenceType.STATIC,
        producer_module=producer_module,
        producer_tier=producer_tier,
        confidence=confidence,
        operation=operation,
        parameters=parameters,
        corroborating_evidence_ids=corroborating_evidence_ids,
        reachability=reachability,
        invoked=invoked,
        known_limitations=known_limitations,
        disassembly_confidence=disassembly_confidence,
        analysis_completeness=analysis_completeness,
        code_snippet=code_snippet,
        finding_type=finding_type,
        detection_method=detection_method,
        library=library,
        provider_internal=provider_internal,
        observed_provider=observed_provider,
        provided_by=provided_by,
    )


def build_algorithm_evidence(
    *,
    evidence_id: str,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    location: Location,
    algorithm: SpecificAlgorithm,
    evidence_type: EvidenceType,
    producer_module: str,
    producer_tier: SpecificAlgorithmTier,
    confidence: Confidence,
    operation: str | None = None,
    parameters: CryptoParameters = _DEFAULT_PARAMETERS,
    corroborating_evidence_ids: tuple[str, ...] = (),
    reachability: Reachability = _DEFAULT_REACHABILITY,
    invoked: InvokedStatus = InvokedStatus.UNKNOWN,
    known_limitations: tuple[CoverageFlag, ...] = (),
    disassembly_confidence: Confidence | None = None,
    analysis_completeness: Confidence | None = None,
    code_snippet: str | None = None,
    finding_type: str | None = None,
    detection_method: str | None = None,
    library: str | None = None,
    provider_internal: bool = False,
    observed_provider: str | None = None,
    provided_by: ProvidedBy | None = None,
) -> EvidenceRecord:
    """Construction path for tiers permitted to name a specific algorithm.
    ``producer_tier`` is typed ``SpecificAlgorithmTier`` — the family-only
    tier (N5) is a distinct enum type and cannot be passed here; see
    ``tests/typing/fixtures/family_only_violation.py``."""
    return EvidenceRecord(
        evidence_id=evidence_id,
        artifact_path=artifact_path,
        containment_chain=containment_chain,
        location=location,
        hypothesis=algorithm,
        evidence_type=evidence_type,
        producer_module=producer_module,
        producer_tier=producer_tier,
        confidence=confidence,
        operation=operation,
        parameters=parameters,
        corroborating_evidence_ids=corroborating_evidence_ids,
        reachability=reachability,
        invoked=invoked,
        known_limitations=known_limitations,
        disassembly_confidence=disassembly_confidence,
        analysis_completeness=analysis_completeness,
        code_snippet=code_snippet,
        finding_type=finding_type,
        detection_method=detection_method,
        library=library,
        provider_internal=provider_internal,
        observed_provider=observed_provider,
        provided_by=provided_by,
    )


def build_certificate_evidence(
    *,
    evidence_id: str,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    location: Location,
    certificate: CertificateMaterial,
    producer_module: str,
    producer_tier: MaterialTier,
    confidence: Confidence,
    operation: str | None = None,
    parameters: CryptoParameters = _DEFAULT_PARAMETERS,
    corroborating_evidence_ids: tuple[str, ...] = (),
    reachability: Reachability = _DEFAULT_REACHABILITY,
    invoked: InvokedStatus = InvokedStatus.UNKNOWN,
    known_limitations: tuple[CoverageFlag, ...] = (),
    disassembly_confidence: Confidence | None = None,
    analysis_completeness: Confidence | None = None,
    code_snippet: str | None = None,
    finding_type: str | None = None,
    detection_method: str | None = None,
    library: str | None = None,
    provider_internal: bool = False,
    observed_provider: str | None = None,
    provided_by: ProvidedBy | None = None,
) -> EvidenceRecord:
    """M4's construction path for a parsed X.509 certificate — `producer_tier`
    is typed `MaterialTier`, mirroring `build_family_evidence`/
    `build_algorithm_evidence`'s "typed builder ties tier and hypothesis
    together" shape."""
    return EvidenceRecord(
        evidence_id=evidence_id,
        artifact_path=artifact_path,
        containment_chain=containment_chain,
        location=location,
        hypothesis=certificate,
        evidence_type=EvidenceType.STATIC,
        producer_module=producer_module,
        producer_tier=producer_tier,
        confidence=confidence,
        operation=operation,
        parameters=parameters,
        corroborating_evidence_ids=corroborating_evidence_ids,
        reachability=reachability,
        invoked=invoked,
        known_limitations=known_limitations,
        disassembly_confidence=disassembly_confidence,
        analysis_completeness=analysis_completeness,
        code_snippet=code_snippet,
        finding_type=finding_type,
        detection_method=detection_method,
        library=library,
        provider_internal=provider_internal,
        observed_provider=observed_provider,
        provided_by=provided_by,
    )


def build_related_material_evidence(
    *,
    evidence_id: str,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    location: Location,
    material: RelatedCryptoMaterial,
    producer_module: str,
    producer_tier: MaterialTier,
    confidence: Confidence,
    operation: str | None = None,
    parameters: CryptoParameters = _DEFAULT_PARAMETERS,
    corroborating_evidence_ids: tuple[str, ...] = (),
    reachability: Reachability = _DEFAULT_REACHABILITY,
    invoked: InvokedStatus = InvokedStatus.UNKNOWN,
    known_limitations: tuple[CoverageFlag, ...] = (),
    disassembly_confidence: Confidence | None = None,
    analysis_completeness: Confidence | None = None,
    code_snippet: str | None = None,
    finding_type: str | None = None,
    detection_method: str | None = None,
    library: str | None = None,
    provider_internal: bool = False,
    observed_provider: str | None = None,
    provided_by: ProvidedBy | None = None,
) -> EvidenceRecord:
    """M4's construction path for a keystore entry / standalone key —
    `producer_tier` is typed `MaterialTier`."""
    return EvidenceRecord(
        evidence_id=evidence_id,
        artifact_path=artifact_path,
        containment_chain=containment_chain,
        location=location,
        hypothesis=material,
        evidence_type=EvidenceType.STATIC,
        producer_module=producer_module,
        producer_tier=producer_tier,
        confidence=confidence,
        operation=operation,
        parameters=parameters,
        corroborating_evidence_ids=corroborating_evidence_ids,
        reachability=reachability,
        invoked=invoked,
        known_limitations=known_limitations,
        disassembly_confidence=disassembly_confidence,
        analysis_completeness=analysis_completeness,
        code_snippet=code_snippet,
        finding_type=finding_type,
        detection_method=detection_method,
        library=library,
        provider_internal=provider_internal,
        observed_provider=observed_provider,
        provided_by=provided_by,
    )


def build_protocol_evidence(
    *,
    evidence_id: str,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    location: Location,
    protocol: ProtocolConfig,
    evidence_type: EvidenceType,
    producer_module: str,
    producer_tier: MaterialTier | SpecificAlgorithmTier,
    confidence: Confidence,
    operation: str | None = None,
    parameters: CryptoParameters = _DEFAULT_PARAMETERS,
    corroborating_evidence_ids: tuple[str, ...] = (),
    reachability: Reachability = _DEFAULT_REACHABILITY,
    invoked: InvokedStatus = InvokedStatus.UNKNOWN,
    known_limitations: tuple[CoverageFlag, ...] = (),
    disassembly_confidence: Confidence | None = None,
    analysis_completeness: Confidence | None = None,
    code_snippet: str | None = None,
    finding_type: str | None = None,
    detection_method: str | None = None,
    library: str | None = None,
    provider_internal: bool = False,
    observed_provider: str | None = None,
    provided_by: ProvidedBy | None = None,
) -> EvidenceRecord:
    """Construction path for a TLS/protocol-config claim, from either of the
    two producers that can legitimately make one:

    - **M4** (`_internal/artifact_config/`) — a *configured* protocol claim
      read off an artifact (`java.security` disabled algorithms, OpenSSL
      config, Android Network Security Config, Spring Boot `server.ssl.*`).
      `MaterialTier.M4_MATERIAL` + `EvidenceType.STATIC`.
    - **M6** (`_internal/dynamic/`) — a *negotiated* protocol claim observed
      at runtime, which per the architecture doc (§10) is the clearest
      dynamic-exclusive fact there is: the negotiated suite/version does not
      exist until two systems actually talk.
      `SpecificAlgorithmTier.RUNTIME_OBSERVED` + `EvidenceType.RUNTIME_OBSERVED`.

    `evidence_type` is therefore an explicit parameter here (matching
    `build_algorithm_evidence`, which has always had one) rather than
    hardcoded `STATIC` as it was while M4 was the only producer. The
    configured-vs-negotiated distinction the merged M6 plan insists on stays
    visible in the output through exactly this pair of fields, not through
    two separate hypothesis types.
    """
    return EvidenceRecord(
        evidence_id=evidence_id,
        artifact_path=artifact_path,
        containment_chain=containment_chain,
        location=location,
        hypothesis=protocol,
        evidence_type=evidence_type,
        producer_module=producer_module,
        producer_tier=producer_tier,
        confidence=confidence,
        operation=operation,
        parameters=parameters,
        corroborating_evidence_ids=corroborating_evidence_ids,
        reachability=reachability,
        invoked=invoked,
        known_limitations=known_limitations,
        disassembly_confidence=disassembly_confidence,
        analysis_completeness=analysis_completeness,
        code_snippet=code_snippet,
        finding_type=finding_type,
        detection_method=detection_method,
        library=library,
        provider_internal=provider_internal,
        observed_provider=observed_provider,
        provided_by=provided_by,
    )
