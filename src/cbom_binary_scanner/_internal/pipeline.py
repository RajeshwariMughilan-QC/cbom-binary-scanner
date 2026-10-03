"""The M0->M1->M3 orchestrator — the first thing in this project that runs
extract -> route -> (protector-check -> packer-unpack-and-rescan) ->
N2/N3/N3b/OID -> aggregate on an arbitrary input file. Every module this
composes (`extract_recursive`, `route`, `detect_protector`, `detect_packer`,
`unpack_upx`, `analyze_native_metadata`, `scan_constants`,
`scan_bignum_constants`, `scan_oids`) was built and unit-tested in
isolation through Phases 0-4 and the earlier gap-closure steps; this module
is where they're actually run together for the first time.

See docs/pipeline.md for the full per-file decision order and exactly which
coverage flag fires on every skip/stop/degrade path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path

from cbom_binary_scanner._internal.artifact_config.include_resolver import context_for
from cbom_binary_scanner._internal.artifact_config.scanner import (
    ArtifactConfigResult,
    find_artifact_config,
)
from cbom_binary_scanner._internal.composition.capabilities import capabilities_for
from cbom_binary_scanner._internal.composition.jvm_manifest import find_bouncycastle_version
from cbom_binary_scanner._internal.composition.scanner import (
    LibraryFingerprint,
    find_library_fingerprints,
)
from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.correlator.correlate import correlate
from cbom_binary_scanner._internal.dispatch.router import AnalyzerTarget, WorkPlan, route
from cbom_binary_scanner._internal.dynamic.normalize import to_evidence
from cbom_binary_scanner._internal.dynamic.observe import DynamicObservation, observe
from cbom_binary_scanner._internal.dynamic.plan import (
    ARTIFACT_PLACEHOLDER,
    ObservationRequest,
)
from cbom_binary_scanner._internal.dynamic.summary import DynamicRunSummary
from cbom_binary_scanner._internal.evidence import (
    COMPILED_IN_TABLE,
    CertificateMaterial,
    Confidence,
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
    EvidenceType,
    Location,
    MaterialTier,
    ProtocolConfig,
    ProvidedBy,
    Reachability,
    ReachabilityStatus,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    build_certificate_evidence,
    build_protocol_evidence,
    build_related_material_evidence,
    hypothesis_name,
)
from cbom_binary_scanner._internal.ingest.containment import ContainmentChain
from cbom_binary_scanner._internal.ingest.dedup import DedupCache
from cbom_binary_scanner._internal.ingest.extract import (
    ExtractedFile,
    ExtractLimits,
    extract_recursive,
)
from cbom_binary_scanner._internal.managed.cilfile import build_cil_methods_by_rid
from cbom_binary_scanner._internal.managed.classfile import ParsedClass, parse_class
from cbom_binary_scanner._internal.managed.dex_resolver import (
    analyze_dex_group,
    androguard_available,
)
from cbom_binary_scanner._internal.managed.dotnet_metadata import (
    analyze_dotnet_metadata,
    parse_dotnet_metadata,
)
from cbom_binary_scanner._internal.managed.dotnet_resolver import analyze_cil_methods
from cbom_binary_scanner._internal.managed.native_delegation import find_native_delegations
from cbom_binary_scanner._internal.managed.reflection import analyze_reflection
from cbom_binary_scanner._internal.managed.resolver import analyze_managed_classes
from cbom_binary_scanner._internal.native.bignum_scanner import scan_bignum_constants
from cbom_binary_scanner._internal.native.constants import scan_constants
from cbom_binary_scanner._internal.native.go_buildinfo import (
    GoBuildInfo,
    GoBuildInfoEncoding,
    GoDebugSurface,
    read_build_info,
)
from cbom_binary_scanner._internal.native.go_pclntab import (
    GoCryptoKind,
    is_go_binary,
    scan_go_symbols,
)
from cbom_binary_scanner._internal.native.instruction_constants import (
    capstone_available,
    scan_instruction_constants,
)
from cbom_binary_scanner._internal.native.metadata import analyze_native_metadata
from cbom_binary_scanner._internal.native.oid_scanner import scan_oids
from cbom_binary_scanner._internal.native.packer import detect_packer
from cbom_binary_scanner._internal.native.placement import resolve as resolve_placement
from cbom_binary_scanner._internal.native.protector import detect_protector
from cbom_binary_scanner._internal.native.symbols import SymbolIndex, build_symbol_index
from cbom_binary_scanner._internal.native.unpack import unpack_upx
from cbom_binary_scanner._internal.native.xrefs import XrefIndex, deferred_xref_index
from cbom_binary_scanner._internal.ports import Logger, TempDirFactory
from cbom_binary_scanner._internal.result import ScanResult
from cbom_binary_scanner._internal.x1.ciphersuites import decompose
from cbom_binary_scanner._internal.x1.compiled import CURVE_SCAN_PROFILES
from cbom_binary_scanner._internal.x1.group_profiles import GROUP_PROFILES
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

_NATIVE_LIBRARY_EXTENSIONS = (".so", ".dll", ".dylib")

_MAX_UNPACK_DEPTH = 4  # bounded, per "no unbounded recursion" — a packed-inside-packed
# chain deeper than this is a real anomaly, not a case worth chasing indefinitely.


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"pipeline-{counter[0]}"


@dataclass(frozen=True)
class CompositionResult:
    fingerprints: tuple[LibraryFingerprint, ...]
    coverage: tuple[CoverageFlag, ...]


def analyze_composition(
    data: bytes, artifact_path: str, containment_chain: tuple[str, ...]
) -> CompositionResult:
    """M5's per-file hook: native library fingerprinting
    (`composition/scanner.py`) and BouncyCastle's real JAR-manifest lookup
    (`composition/jvm_manifest.py`) both run unconditionally over whatever
    bytes are passed in — a `.class` group's manifest bytes never contain a
    native library's version banner or symbol names, and a native binary
    never contains a `Bundle-Version:` manifest line, so running both scans
    against either input is safe and lets one function serve both call
    sites (a NATIVE-routed file's raw bytes, or a MANAGED_JVM group's
    sibling `META-INF/MANIFEST.MF` bytes — see pipeline wiring below)
    rather than needing a caller-supplied "which kind of input is this"
    flag. ``artifact_path``/``containment_chain`` are accepted for the same
    per-file hook shape every other producer in this module uses, even
    though this producer's own output (`LibraryFingerprint`) carries no
    location — evidence promotion (which does need them) happens in
    `_promote_composition_hits`, not here.
    """
    fingerprints = list(find_library_fingerprints(data))

    bc_version = find_bouncycastle_version(data)
    if bc_version is not None:
        fingerprints.append(
            LibraryFingerprint(
                name="BouncyCastle",
                ecosystem="maven",
                version=bc_version,
                confidence=Confidence.HIGH,
                source="version_string",
            )
        )

    coverage: list[CoverageFlag] = []
    if any(fp.version is not None for fp in fingerprints):
        coverage.append(CoverageFlag.LIBRARY_FINGERPRINT_RESOLVED)
    elif fingerprints:
        coverage.append(CoverageFlag.LIBRARY_PRESENCE_VERSION_UNKNOWN)

    return CompositionResult(fingerprints=tuple(fingerprints), coverage=tuple(coverage))


def _composition_coverage_detail(fingerprints: tuple[LibraryFingerprint, ...]) -> str:
    return ", ".join(f"{fp.name} {fp.version or '(unknown version)'}" for fp in fingerprints)


def _promote_composition_hits(
    fingerprints: tuple[LibraryFingerprint, ...],
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
) -> list[EvidenceRecord]:
    """Turns a resolved fingerprint's known capability set into real
    LIBRARY_DECLARED evidence — the same generic, weakest tier
    `dotnet_metadata.py` already uses for ".NET BCL declares this type", now
    populating `ProvidedBy.version` with real third-party version data for
    the first time (grep-confirmed: `dotnet_metadata.py`'s one existing
    `ProvidedBy(...)` call site leaves `version` at its `""` default)."""
    records: list[EvidenceRecord] = []
    for fingerprint in fingerprints:
        if fingerprint.version is None:
            continue
        capabilities = capabilities_for(fingerprint.name, fingerprint.version)
        if not capabilities.resolved:
            continue
        for algorithm_name in sorted(capabilities.algorithms_present):
            records.append(
                build_algorithm_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=Location(),
                    algorithm=SpecificAlgorithm(name=algorithm_name),
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M5",
                    producer_tier=SpecificAlgorithmTier.LIBRARY_DECLARED,
                    confidence=score(SpecificAlgorithmTier.LIBRARY_DECLARED, 0),
                    operation="library capability",
                    detection_method=f"composition:{fingerprint.source}",
                    provided_by=ProvidedBy(
                        name=fingerprint.name,
                        ecosystem=fingerprint.ecosystem,
                        version=fingerprint.version,
                    ),
                )
            )
    return records


def _locate(
    data: bytes,
    offset: int,
    symbols: SymbolIndex | None = None,
    xrefs: XrefIndex | None = None,
) -> Location:
    """A byte offset, placed (Phase L1).

    Every constant-scanning tier reported a bare file offset, which on an 8 MB
    static archive means "somewhere in here". `placement.resolve` turns that
    into a section and, where the format defines one, a virtual address; for an
    archive it also names the member, which is the unit a reader actually
    navigates to. Falls back to the offset alone when the container is not one
    we parse — an unplaced finding is still a finding.
    """
    placement = resolve_placement(data, offset)
    if placement is None:
        return Location(offset=offset)
    # Phase L2: the symbol table names the function, where there is one. Only
    # genuine containment counts — see `symbols.py` on why nearest-preceding is
    # refused. A constant in an anonymous pool stays unnamed here and waits for
    # L3's relocation cross-reference rather than borrowing its neighbour's name.
    symbol = symbols.at(offset) if symbols is not None else None
    # Phase L3: a constant table is not inside a function, so `function` names
    # the table and `referenced_by` names the code that uses it — which is the
    # question a migration reader actually has about a constant.
    users: tuple[str, ...] = ()
    if symbol is not None and xrefs is not None and not symbol.is_function:
        users = xrefs.users_of(offset, symbol.name)
    return Location(
        offset=offset,
        address=placement.virtual_address,
        section=placement.section,
        file=placement.member,
        function=symbol.name if symbol is not None else None,
        referenced_by=users,
    )


def _promote_constant_hits(
    data: bytes,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
    symbols: SymbolIndex | None = None,
    xrefs: XrefIndex | None = None,
) -> list[EvidenceRecord]:
    records = []
    for hit in scan_constants(data):
        records.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=_locate(data, hit.offset, symbols, xrefs),
                algorithm=SpecificAlgorithm(name=hit.registry_ref),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N3_CONSTANTS,
                confidence=score(SpecificAlgorithmTier.N3_CONSTANTS, 0),
                operation="fixed-constant match",
                detection_method=f"yara:{hit.marker_name}",
            )
        )
    return records


def _promote_bignum_hits(
    data: bytes,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
    symbols: SymbolIndex | None = None,
    xrefs: XrefIndex | None = None,
) -> list[EvidenceRecord]:
    records = []
    for hit in scan_bignum_constants(data, ALL_PROFILES + CURVE_SCAN_PROFILES + GROUP_PROFILES):
        records.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=_locate(data, hit.offset, symbols, xrefs),
                algorithm=SpecificAlgorithm(name=hit.registry_ref),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N3B_BIGNUM,
                confidence=score(SpecificAlgorithmTier.N3B_BIGNUM, 0),
                operation="big-integer constant match",
                detection_method=f"bignum:{hit.constant_name}:{hit.representation.value}",
            )
        )
    return records


def _promote_instruction_constant_hits(
    data: bytes,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
    symbols: SymbolIndex | None = None,
    xrefs: XrefIndex | None = None,
) -> list[EvidenceRecord]:
    records = []
    for hit in scan_instruction_constants(data):
        records.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=_locate(data, hit.offset, symbols, xrefs),
                algorithm=SpecificAlgorithm(name=hit.registry_ref),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS,
                confidence=score(SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS, 0),
                operation="instruction-operand constants",
                detection_method=f"insn-constants:{hit.rule}:{hit.matched}/{hit.total}",
            )
        )
    return records


# Go's linker drops unreferenced functions, so a name surviving into
# `pclntab` means something referenced it. That is a real reachability signal
# — stronger than a constant sitting in an unreferenced vendored table — but
# not proof, since `reflect` and `//go:linkname` retain otherwise-dead code.
# Hence REACHABLE at LOW, and `invoked` left UNKNOWN: only M6 observes.
_GO_LINKED = Reachability(status=ReachabilityStatus.REACHABLE, confidence=Confidence.LOW)


def _promote_go_symbol_hits(
    data: bytes, artifact_path: str, containment: tuple[str, ...], id_counter: list[int]
) -> tuple[list[EvidenceRecord], list[CoverageRecord]]:
    """Go `pclntab` function names -> evidence (dossier 0002).

    Reports one record per crypto package rather than per function: 548
    `crypto/tls` records would swamp the evidence list to say a single thing.
    `function_count` carries the weight that would otherwise be lost, and
    `Location.function` names a real recovered symbol.
    """
    records: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []

    hits = scan_go_symbols(data)
    if not hits:
        # "Go binary we could not read" and "not a Go binary" are different
        # claims, and only the first is a coverage gap.
        if is_go_binary(data):
            coverage.append(
                CoverageRecord(
                    CoverageFlag.GO_BUILDINFO_STRIPPED,
                    detail="Go build metadata present but pclntab not parseable "
                    "(stripped, obfuscated, or an unsupported format version)",
                )
            )
        return records, coverage

    for hit in hits:
        records.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=Location(offset=hit.offset, function=hit.function, address=hit.address),
                algorithm=SpecificAlgorithm(name=hit.registry_ref),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N2_METADATA,
                confidence=score(SpecificAlgorithmTier.N2_METADATA, 0),
                operation=hit.operation,
                reachability=_GO_LINKED,
                detection_method=(f"go-pclntab:{hit.package}:{hit.function_count}-functions"),
                library=hit.package,
            )
        )

    coverage.append(
        CoverageRecord(
            CoverageFlag.GO_STDLIB_FINGERPRINTS,
            detail=(
                f"{len(hits)} crypto packages recovered from pclntab; "
                f"{sum(1 for h in hits if h.kind is GoCryptoKind.ASYMMETRIC)} asymmetric, "
                f"{sum(1 for h in hits if h.kind is GoCryptoKind.POST_QUANTUM)} post-quantum"
            ),
        )
    )
    return records, coverage


def _promote_go_build_info(
    data: bytes, artifact_path: str, containment: tuple[str, ...], id_counter: list[int]
) -> tuple[list[EvidenceRecord], list[CoverageRecord], list[LibraryFingerprint]]:
    """Go `buildinfo` -> exact dependency versions and build crypto policy
    (dossier 0003).

    Two distinct kinds of evidence out of one blob:

    - **`DefaultGODEBUG`** records the compatibility defaults compiled in. A
      non-default crypto setting is a *fact read off the artifact*, so it gets
      `MaterialTier.M4_MATERIAL` at `VERY_HIGH` — the same treatment M4 gives a
      parsed certificate field, and for the same reason. How each setting
      surfaces is declared in the table, never inferred from the name:
      `tls3des=1` says an algorithm is reachable, `tlsmlkem=0` says one is
      *not*, and emitting an `ml-kem` asset for the latter would invert it.
    - **`dep` lines** give module + exact version, which is what M5's
      fingerprinting has to guess at. Emitted as `LibraryFingerprint` so the
      two corroborate where they overlap.
    """
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    fingerprints: list[LibraryFingerprint] = []

    info = read_build_info(data)
    if info is None:
        return evidence, coverage, fingerprints

    location = Location(offset=info.offset)

    if info.encoding is GoBuildInfoEncoding.POINTER:
        # Pre-1.18 stores virtual addresses of the strings; following them
        # needs ELF/PE section parsing, which is out of scope. Say so rather
        # than let an unreadable build look like one with nothing in it.
        coverage.append(
            CoverageRecord(
                CoverageFlag.GO_BUILDINFO_STRIPPED,
                detail=(
                    "Go buildinfo uses the pre-1.18 pointer encoding; "
                    "toolchain version, dependencies and build settings not recovered"
                ),
            )
        )
        return evidence, coverage, fingerprints

    for finding in info.godebug:
        if finding.surface is GoDebugSurface.DISABLED_ALGORITHM:
            # The finding is that the algorithm is NOT available. Emitting it
            # as present would invert it; emitting nothing would lose the most
            # migration-relevant fact the build metadata carries.
            evidence.append(
                build_protocol_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    protocol=ProtocolConfig(
                        protocol_type="tls",
                        disabled_features=(finding.algorithm,) if finding.algorithm else (),
                    ),
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M3",
                    producer_tier=MaterialTier.M4_MATERIAL,
                    confidence=Confidence.VERY_HIGH,
                    operation=finding.meaning,
                    detection_method=f"go-godebug:{finding.setting}={finding.value}",
                )
            )
        elif finding.surface is GoDebugSurface.TLS_CONFIG:
            evidence.append(
                build_protocol_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    protocol=ProtocolConfig(
                        protocol_type="tls",
                        version=finding.tls_version,
                        cipher_suites=(finding.algorithm,) if finding.algorithm else (),
                    ),
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M3",
                    producer_tier=MaterialTier.M4_MATERIAL,
                    confidence=Confidence.VERY_HIGH,
                    operation=finding.meaning,
                    detection_method=f"go-godebug:{finding.setting}={finding.value}",
                )
            )
        elif finding.surface is GoDebugSurface.WEAK_ALGORITHM and finding.algorithm:
            evidence.append(
                build_algorithm_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    algorithm=SpecificAlgorithm(name=finding.algorithm),
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M3",
                    producer_tier=SpecificAlgorithmTier.N2_METADATA,
                    confidence=Confidence.VERY_HIGH,
                    operation=finding.meaning,
                    detection_method=f"go-godebug:{finding.setting}={finding.value}",
                )
            )

    for module in info.dependencies:
        if module.is_crypto:
            # An exact version on a crypto dependency is the most actionable
            # row a CBOM carries, and a fingerprint alone never reaches the
            # document -- it only feeds the correlator's version-constraint
            # rule. Promote it, or the version is computed and dropped.
            evidence.append(
                build_algorithm_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    algorithm=SpecificAlgorithm(name=module.path.rsplit("/", 1)[-1]),
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M5",
                    producer_tier=SpecificAlgorithmTier.LIBRARY_DECLARED,
                    confidence=score(SpecificAlgorithmTier.LIBRARY_DECLARED, 0),
                    operation="Go module dependency",
                    detection_method=f"go-buildinfo:dep:{module.path}",
                    library=module.path,
                    provided_by=ProvidedBy(
                        name=module.path, ecosystem="go", version=module.version
                    ),
                )
            )
        fingerprints.append(
            LibraryFingerprint(
                name=module.path,
                ecosystem="go",
                version=module.version,
                # The artifact states the version outright; unlike a banner
                # match there is nothing to be wrong about.
                confidence=Confidence.VERY_HIGH,
                source="go_buildinfo",
            )
        )

    coverage.append(
        CoverageRecord(
            CoverageFlag.GO_STDLIB_FINGERPRINTS,
            detail=_go_build_detail(info),
        )
    )
    return evidence, coverage, fingerprints


def _go_build_detail(info: GoBuildInfo) -> str:
    """The build summary, including the settings that are real but do not fit
    a hypothesis shape — certificate-parsing strictness and RNG seeding. They
    belong in the record even though they are not algorithm claims."""
    parts = [f"toolchain {info.toolchain}"] if info.toolchain else []
    if info.main_module is not None:
        parts.append(f"main module {info.main_module.path}")
    parts.append(f"{len(info.dependencies)} dependencies with exact versions")
    if info.fips_mode is not None:
        parts.append(f"FIPS 140-3 mode {info.fips_mode}")
    # Every non-default setting, not only the NOTE_ONLY ones. The correlator
    # collapses all ProtocolConfig records onto `protocol_type`, so a TLS
    # setting does not survive as its own asset — `tlsmlkem=0`, an *absence*
    # claim the schema has no hypothesis shape for, would otherwise be visible
    # only deep in the evidence list. Listing them all here keeps the summary
    # complete regardless of which ones minted an asset.
    notes = [f"{f.setting}={f.value} ({f.meaning})" for f in info.godebug]
    if notes:
        parts.append("non-default crypto settings: " + "; ".join(notes))
    return "; ".join(parts)


def _promote_oid_hits(
    data: bytes,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
    symbols: SymbolIndex | None = None,
    xrefs: XrefIndex | None = None,
) -> list[EvidenceRecord]:
    records = []
    for hit in scan_oids(data):
        records.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=_locate(data, hit.offset, symbols, xrefs),
                algorithm=SpecificAlgorithm(name=hit.registry_ref),
                evidence_type=EvidenceType.STATIC,
                producer_module="M2",  # N2-adjacent — see oid_scanner.py's docstring
                producer_tier=SpecificAlgorithmTier.N2_METADATA,
                confidence=score(SpecificAlgorithmTier.N2_METADATA, 0),
                operation="OID match",
                detection_method=f"oid:{hit.oid}",
            )
        )
    return records


_KEY_SIZE_IN_NAME = re.compile(r"(?<=[a-z])(128|192|256)(?=[a-z]|$)")


def _base_key(name: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    return _KEY_SIZE_IN_NAME.sub("", key)


def _mark_oid_table_only(evidence: list[EvidenceRecord]) -> list[str]:
    """Rewrite, in place, every OID-derived record that no other tier in this
    file corroborates into a compiled-in-table record (W7, dossier 0010).
    Corroboration is by name after case, punctuation and an embedded key size
    are dropped (`aes-128-cbc` is corroborated by an `aes-cbc` symbol). The
    rewritten names are returned, sorted, for the coverage record."""
    other = {
        _base_key(hypothesis_name(r.hypothesis))
        for r in evidence
        if not (r.detection_method or "").startswith("oid:")
    }
    marked: set[str] = set()
    for index, record in enumerate(evidence):
        if not (record.detection_method or "").startswith("oid:"):
            continue
        name = hypothesis_name(record.hypothesis)
        if _base_key(name) in other:
            continue
        evidence[index] = replace(record, finding_type=COMPILED_IN_TABLE)
        marked.add(name)
    return sorted(marked)


def analyze_artifact_config(
    data: bytes,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    local_path: Path | None = None,
) -> ArtifactConfigResult:
    """M4's per-file hook: content-sniffs `data` for a certificate,
    keystore, standalone key, or crypto policy/app-config file. Called
    unconditionally in `_analyze_one_file` — not gated by `AnalyzerTarget`
    (router.py's own docstring: "every format still gets considered by M4
    ... in parallel regardless of what this router decides") — since a
    `.pem`/`.jks`/config file is exactly the class of file the magic-byte
    router's fallback case (`UNRECOGNIZED_FORMAT`) drops today.
    `find_artifact_config`'s own content-sniff is what decides cheaply
    whether there's anything to do for the large majority of files that are
    neither."""
    filename = containment_chain[-1] if containment_chain else artifact_path
    # Server configurations `include` other files; those are read only from inside the
    # scan, rooted where this file's containing archive or directory was extracted.
    include = (
        context_for(local_path, containment_chain[-1])
        if local_path is not None and containment_chain
        else None
    )
    return find_artifact_config(data, filename, include)


def _promote_artifact_config_hits(
    result: ArtifactConfigResult,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
) -> tuple[list[EvidenceRecord], list[CoverageRecord]]:
    """Turns M4's raw findings into real `EvidenceRecord`s — every non-
    algorithm hypothesis (`CertificateMaterial`/`RelatedCryptoMaterial`/
    `ProtocolConfig`) uses `MaterialTier.M4_MATERIAL` at `Confidence.
    VERY_HIGH` (a parsed cert's expiry date is a fact, not an inference, per
    the plan's own reasoning) — a Spring Security encoder finding
    (`SpecificAlgorithm`) is a genuine declaration-plus-usage claim (the
    bean's `class` both declares and, once wired, causes use of that
    encoder), so it reuses `SpecificAlgorithmTier.DECLARATION_USAGE` rather
    than inventing a second producer tier."""
    evidence: list[EvidenceRecord] = []
    location = Location(file=containment[-1] if containment else artifact_path)

    for finding in result.findings:
        if isinstance(finding, CertificateMaterial):
            evidence.append(
                build_certificate_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    certificate=finding,
                    producer_module="M4",
                    producer_tier=MaterialTier.M4_MATERIAL,
                    confidence=Confidence.VERY_HIGH,
                    detection_method=f"artifact_config:{result.source}",
                )
            )
        elif isinstance(finding, RelatedCryptoMaterial):
            evidence.append(
                build_related_material_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    material=finding,
                    producer_module="M4",
                    producer_tier=MaterialTier.M4_MATERIAL,
                    confidence=Confidence.VERY_HIGH,
                    detection_method=f"artifact_config:{result.source}",
                )
            )
        elif isinstance(finding, ProtocolConfig):
            evidence.append(
                build_protocol_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    protocol=finding,
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M4",
                    producer_tier=MaterialTier.M4_MATERIAL,
                    confidence=Confidence.VERY_HIGH,
                    detection_method=f"artifact_config:{result.source}",
                )
            )
            evidence.extend(
                _decompose_configured_suites(
                    finding,
                    artifact_path=artifact_path,
                    containment=containment,
                    location=location,
                    source=result.source,
                    id_counter=id_counter,
                )
            )
        else:
            evidence.append(
                build_algorithm_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    algorithm=finding,
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M4",
                    producer_tier=SpecificAlgorithmTier.DECLARATION_USAGE,
                    confidence=score(SpecificAlgorithmTier.DECLARATION_USAGE, 0),
                    detection_method=f"artifact_config:{result.source}",
                )
            )

    coverage = [CoverageRecord(flag) for flag in result.coverage]
    return evidence, coverage


def _decompose_configured_suites(
    finding: ProtocolConfig,
    *,
    artifact_path: str,
    containment: tuple[str, ...],
    location: Location,
    source: str | None,
    id_counter: list[int],
) -> list[EvidenceRecord]:
    """The algorithms a configured cipher suite names, as their own evidence.

    A `ProtocolConfig` records the suite string verbatim, which is the right
    thing to record but not a thing a CBOM reader can act on: the question is
    which algorithms the configuration selects, and the suite name is a
    compound answer to it. `x1/ciphersuites.py` resolves the string against a
    vendored decomposition table under any of its three spellings.

    Deliberately emitted at `DECLARATION_USAGE`, the same tier as every other
    M4 config finding and one step below a call site: a configured suite says
    the software is willing to negotiate these algorithms, not that it did.

    A string the table does not know yields nothing rather than a parse
    attempt. That is load-bearing here beyond the usual reason — a
    `java.security` `ProtocolConfig` carries *disabled-algorithm directives*
    (`SSLv3, RC4, DES`), not suite names, and a parser willing to guess would
    turn a policy prohibition into evidence that the algorithm is in use,
    which is precisely backwards.
    """
    records: list[EvidenceRecord] = []
    for suite_name in finding.cipher_suites:
        for algorithm in decompose(suite_name):
            records.append(
                build_algorithm_evidence(
                    evidence_id=_next_id(id_counter),
                    artifact_path=artifact_path,
                    containment_chain=containment,
                    location=location,
                    algorithm=SpecificAlgorithm(name=algorithm.name),
                    evidence_type=EvidenceType.STATIC,
                    producer_module="M4",
                    producer_tier=SpecificAlgorithmTier.DECLARATION_USAGE,
                    confidence=score(SpecificAlgorithmTier.DECLARATION_USAGE, 0),
                    operation=f"tls {algorithm.role}",
                    detection_method=f"ciphersuite:{source or 'unknown'}:{suite_name}",
                )
            )
    return records


def _collect_disabled_algorithm_directives(
    evidence: tuple[EvidenceRecord, ...],
) -> tuple[str, ...]:
    """Flattens the `cipher_suites` of every `java_security`-sourced M4
    `ProtocolConfig` finding in this scan — the real, explicit
    "this algorithm/protocol is disabled" facts `correlator/contradict.py`'s
    rule 3 downgrades a contradicted usage claim against. Deliberately
    filters on `detection_method == "artifact_config:java_security"`, not
    every `ProtocolConfig` record generically — an Android netsec/OpenSSL
    config/Spring Boot `ProtocolConfig` reports a *selected* configuration,
    not a policy prohibition, and conflating the two would let rule 3 invent
    contradictions the policy file never actually states."""
    directives: list[str] = []
    for record in evidence:
        if record.detection_method != "artifact_config:java_security":
            continue
        if isinstance(record.hypothesis, ProtocolConfig):
            directives.extend(record.hypothesis.cipher_suites)
    return tuple(directives)


def _analyze_native_bytes(
    data: bytes,
    artifact_path: str,
    containment: ContainmentChain,
    tmp_dir: Path,
    logger: Logger,
    id_counter: list[int],
    depth: int = 0,
) -> tuple[list[EvidenceRecord], list[CoverageRecord], list[LibraryFingerprint]]:
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    fingerprints: list[LibraryFingerprint] = []

    protector_hit = detect_protector(data)
    if protector_hit is not None:
        logger.info("analysis blocked: %s (%s)", protector_hit.kind.value, protector_hit.evidence)
        coverage.append(
            CoverageRecord(
                CoverageFlag.ANALYSIS_BLOCKED,
                detail=f"{protector_hit.kind.value}: {protector_hit.evidence}",
            )
        )
        return evidence, coverage, fingerprints

    packer_hit = detect_packer(data)
    if packer_hit is not None:
        coverage.append(CoverageRecord(CoverageFlag.PACKER, detail=packer_hit.kind.value))
        if depth >= _MAX_UNPACK_DEPTH:
            coverage.append(
                CoverageRecord(CoverageFlag.TRUNCATED, detail="max unpack depth reached")
            )
            return evidence, coverage, fingerprints

        packed_path = tmp_dir / f"packed-{_next_id(id_counter)}.bin"
        packed_path.write_bytes(data)
        unpack_result = unpack_upx(packed_path, tmp_dir)
        coverage.extend(unpack_result.coverage)
        if unpack_result.unpacked_path is not None:
            nested_containment = containment.descend("upx-unpacked")
            nested_evidence, nested_coverage, nested_fingerprints = _analyze_native_bytes(
                unpack_result.unpacked_path.read_bytes(),
                artifact_path,
                nested_containment,
                tmp_dir,
                logger,
                id_counter,
                depth + 1,
            )
            evidence.extend(nested_evidence)
            coverage.extend(nested_coverage)
            fingerprints.extend(nested_fingerprints)
        return evidence, coverage, fingerprints

    metadata_result = analyze_native_metadata(data, artifact_path, containment.as_tuple())
    evidence.extend(metadata_result.evidence)
    coverage.extend(metadata_result.coverage)

    # Built once per artifact: `libcrypto.a` has ~1,400 members and yields
    # 2,187 findings, so resolving each one independently would re-walk the
    # symbol tables thousands of times.
    symbols = build_symbol_index(data)
    xrefs = deferred_xref_index(data)
    evidence.extend(
        _promote_constant_hits(
            data, artifact_path, containment.as_tuple(), id_counter, symbols, xrefs
        )
    )
    evidence.extend(
        _promote_bignum_hits(
            data, artifact_path, containment.as_tuple(), id_counter, symbols, xrefs
        )
    )
    evidence.extend(
        _promote_oid_hits(data, artifact_path, containment.as_tuple(), id_counter, symbols, xrefs)
    )
    if capstone_available():
        evidence.extend(
            _promote_instruction_constant_hits(
                data, artifact_path, containment.as_tuple(), id_counter, symbols, xrefs
            )
        )
    else:
        coverage.append(
            CoverageRecord(
                CoverageFlag.DISASM_LIB_MISSING,
                detail="capstone not installed — install the 'disasm' extra for N3c",
            )
        )

    table_only = _mark_oid_table_only(evidence)
    if table_only:
        coverage.append(
            CoverageRecord(CoverageFlag.COMPILED_IN_OID_TABLE, detail=", ".join(table_only))
        )

    go_evidence, go_coverage = _promote_go_symbol_hits(
        data, artifact_path, containment.as_tuple(), id_counter
    )
    evidence.extend(go_evidence)
    coverage.extend(go_coverage)

    build_evidence, build_coverage, build_fingerprints = _promote_go_build_info(
        data, artifact_path, containment.as_tuple(), id_counter
    )
    evidence.extend(build_evidence)
    coverage.extend(build_coverage)
    fingerprints.extend(build_fingerprints)

    composition_result = analyze_composition(data, artifact_path, containment.as_tuple())
    fingerprints.extend(composition_result.fingerprints)
    evidence.extend(
        _promote_composition_hits(
            composition_result.fingerprints, artifact_path, containment.as_tuple(), id_counter
        )
    )
    for flag in composition_result.coverage:
        coverage.append(
            CoverageRecord(
                flag, detail=_composition_coverage_detail(composition_result.fingerprints)
            )
        )

    return evidence, coverage, fingerprints


def _analyze_one_file(
    extracted: ExtractedFile,
    plan: WorkPlan,
    data: bytes,
    artifact_path: str,
    tmp_dir: Path,
    logger: Logger,
    id_counter: list[int],
) -> tuple[list[EvidenceRecord], list[CoverageRecord], list[LibraryFingerprint]]:
    evidence: list[EvidenceRecord] = []
    fingerprints: list[LibraryFingerprint] = []

    config_result = analyze_artifact_config(
        data, artifact_path, extracted.containment.as_tuple(), extracted.local_path
    )
    coverage: list[CoverageRecord] = list(plan.coverage)
    if config_result.findings or config_result.coverage:
        # The router's UNRECOGNIZED_FORMAT means "no binary analyzer for
        # this"; M4 recognising the file (a certificate, keystore or TLS
        # config) means it *was* analysed, and anything M4 could not do it
        # flags itself, more specifically. Keeping both reported every
        # certificate scan as an unreadable file.
        coverage = [c for c in coverage if c.flag is not CoverageFlag.UNRECOGNIZED_FORMAT]
    config_evidence, config_coverage = _promote_artifact_config_hits(
        config_result, artifact_path, extracted.containment.as_tuple(), id_counter
    )
    evidence.extend(config_evidence)
    coverage.extend(config_coverage)

    if AnalyzerTarget.NATIVE in plan.targets:
        native_evidence, native_coverage, native_fingerprints = _analyze_native_bytes(
            data, artifact_path, extracted.containment, tmp_dir, logger, id_counter
        )
        evidence.extend(native_evidence)
        coverage.extend(native_coverage)
        fingerprints.extend(native_fingerprints)

    if AnalyzerTarget.MANAGED_DOTNET in plan.targets:
        containment_chain = extracted.containment.as_tuple()
        dotnet_result = analyze_dotnet_metadata(data, artifact_path, containment_chain)
        evidence.extend(dotnet_result.evidence)
        coverage.extend(dotnet_result.coverage)

        # CIL method-body resolution (name-driven crypto factories the
        # declaration-only scan above structurally cannot see) — a single
        # assembly file already contains every method needed for its own
        # cross-method chain resolution, unlike the JVM side's per-class
        # files, so no sibling grouping is needed here.
        metadata = parse_dotnet_metadata(data)
        if metadata is not None:
            cil_methods = build_cil_methods_by_rid(data, metadata)
            cil_result = analyze_cil_methods(cil_methods, artifact_path, containment_chain)
            evidence.extend(cil_result.evidence)
            coverage.extend(cil_result.coverage)

    return evidence, coverage, fingerprints


def _expected_library_basenames(library_names: tuple[str, ...]) -> set[str]:
    """Every filename a `System.loadLibrary`/`System.load`-resolved name
    could plausibly correspond to on disk, across platforms — used only to
    check whether a *sibling* file in the same containment unit already
    covers it (that sibling gets scanned normally through the regular NATIVE
    routing path; this is presence-checking, not a second analysis path).
    Shared between the JVM (`NativeDelegation`) and DEX (`DexNativeDelegation`)
    native-delegation shapes — both carry the same `library_names` field."""
    names: set[str] = set()
    for lib in library_names:
        basename = Path(lib).name
        stem = basename
        for ext in _NATIVE_LIBRARY_EXTENSIONS:
            if stem.endswith(ext):
                stem = stem[: -len(ext)]
        if stem.startswith("lib"):
            stem = stem[3:]
        names.update({basename, stem, f"lib{stem}.so", f"{stem}.dll", f"lib{stem}.dylib"})
    return names


_MANIFEST_MEMBER_NAME = "META-INF/MANIFEST.MF"


def _find_manifest_sibling(siblings: list[ExtractedFile]) -> ExtractedFile | None:
    """A JVM group's own `.class` files never include their jar's own
    `META-INF/MANIFEST.MF` (only MANAGED_JVM-routed members are grouped —
    see `scan_artifact`), but `extract_recursive` still extracts the
    manifest as an ordinary sibling member of the same immediate parent
    archive (`ingest/extract.py`'s `_extract_zip` writes every non-dir zip
    member). This is the same "look at siblings by parent containment key"
    pattern `_expected_library_basenames`/`siblings_by_parent` already use
    for native-delegation resolution, applied here to find BouncyCastle's
    real version source."""
    for sibling in siblings:
        if sibling.containment.parts and sibling.containment.parts[-1] == _MANIFEST_MEMBER_NAME:
            return sibling
    return None


def _analyze_managed_jvm_group(
    group: list[tuple[ExtractedFile, bytes]],
    siblings: list[ExtractedFile],
    artifact_path: str,
    containment_chain: tuple[str, ...],
    id_counter: list[int],
) -> tuple[list[EvidenceRecord], list[CoverageRecord], list[LibraryFingerprint]]:
    """Every `.class` file routed as MANAGED_JVM from the *same* immediate
    containing archive is analyzed together, not one at a time — Step 2's
    cross-class resolver and Step 4's native-delegation detector both need
    to see sibling classes to work at all (a chained getter or a
    `System.loadLibrary` call can live in a different class than the call
    site that needs it).

    ``id_counter`` is the same scan-wide counter ``scan_artifact`` threads
    into every native file's analysis — shared here (not a fresh
    per-group ``[0]``) so this function's own ``pipeline-N``-prefixed
    composition-evidence IDs (via ``_promote_composition_hits`` ->
    ``_next_id``) never collide with a native file's, since both draw from
    the same prefix (unlike the resolver/reflection helpers below, which
    use their own distinctly-prefixed counters and don't need one)."""
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    fingerprints: list[LibraryFingerprint] = []

    manifest_sibling = _find_manifest_sibling(siblings)
    if manifest_sibling is not None:
        manifest_bytes = manifest_sibling.local_path.read_bytes()
        composition_result = analyze_composition(manifest_bytes, artifact_path, containment_chain)
        fingerprints.extend(composition_result.fingerprints)
        evidence.extend(
            _promote_composition_hits(
                composition_result.fingerprints, artifact_path, containment_chain, id_counter
            )
        )
        for flag in composition_result.coverage:
            coverage.append(
                CoverageRecord(
                    flag, detail=_composition_coverage_detail(composition_result.fingerprints)
                )
            )

    parsed_classes: list[ParsedClass] = []

    for extracted_file, data in group:
        parsed = parse_class(data)
        if parsed is None:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.MANAGED_CLASS_PARSE_FAILED,
                    detail=extracted_file.containment.render(),
                )
            )
            continue
        parsed_classes.append(parsed)

    if not parsed_classes:
        return evidence, coverage, fingerprints
    classes = tuple(parsed_classes)

    resolver_result = analyze_managed_classes(classes, artifact_path, containment_chain)
    evidence.extend(resolver_result.evidence)
    coverage.extend(resolver_result.coverage)

    reflection_result = analyze_reflection(classes, artifact_path, containment_chain)
    evidence.extend(reflection_result.evidence)
    coverage.extend(reflection_result.coverage)

    for delegation in find_native_delegations(classes):
        expected = _expected_library_basenames(delegation.library_names)
        matched_siblings = [
            sibling for sibling in siblings if Path(sibling.containment.parts[-1]).name in expected
        ]
        if not matched_siblings:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND,
                    detail=(
                        f"{delegation.class_name} native_methods="
                        f"{','.join(delegation.native_methods)} "
                        f"expected_libraries={','.join(delegation.library_names) or '(unresolved)'}"
                    ),
                )
            )
            continue
        for matched in matched_siblings:
            # Format is `<delegating class> -> <matched sibling containment
            # path>` — parsed back apart by correlator/link.py to tie the
            # JVM-side finding to the M3 evidence found in that specific
            # file (rule 4, the managed-to-native bridge). Neither half can
            # contain " -> " (class internal names use `/`/`$`; containment
            # paths render with `!/`), so this split is unambiguous.
            coverage.append(
                CoverageRecord(
                    CoverageFlag.NATIVE_DELEGATION_RESOLVED,
                    detail=f"{delegation.class_name} -> {matched.containment.render()}",
                )
            )

    return evidence, coverage, fingerprints


def _analyze_managed_dex_group(
    group: list[tuple[ExtractedFile, bytes]],
    siblings: list[ExtractedFile],
    artifact_path: str,
    containment_chain: tuple[str, ...],
) -> tuple[list[EvidenceRecord], list[CoverageRecord]]:
    """Gap-closure roadmap Phase 1: every `classes.dex`/`classesN.dex` file
    from the same immediate containing archive (an APK's multidex files,
    most commonly) is analyzed together in one shared androguard `Analysis`
    (see `dex_resolver.analyze_dex_group`) — the DEX analogue of
    `_analyze_managed_jvm_group`'s per-jar class grouping, and the same
    "match a native-delegation target against a sibling in this containment
    unit" pattern, reused via `_expected_library_basenames`."""
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []

    if not androguard_available():
        coverage.append(
            CoverageRecord(
                CoverageFlag.ANDROID_LIB_MISSING,
                detail="androguard not installed — install the 'android' extra to analyze DEX",
            )
        )
        return evidence, coverage

    dex_blobs = [data for _extracted_file, data in group]
    result = analyze_dex_group(dex_blobs, artifact_path, containment_chain)
    evidence.extend(result.evidence)
    coverage.extend(result.coverage)

    for delegation in result.native_delegations:
        expected = _expected_library_basenames(delegation.library_names)
        matched_siblings = [
            sibling for sibling in siblings if Path(sibling.containment.parts[-1]).name in expected
        ]
        if not matched_siblings:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.NATIVE_DELEGATION_LIBRARY_NOT_FOUND,
                    detail=(
                        f"{delegation.class_name} native_methods="
                        f"{','.join(delegation.native_methods)} "
                        f"expected_libraries={','.join(delegation.library_names) or '(unresolved)'}"
                    ),
                )
            )
            continue
        for matched in matched_siblings:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.NATIVE_DELEGATION_RESOLVED,
                    detail=f"{delegation.class_name} -> {matched.containment.render()}",
                )
            )

    return evidence, coverage


def _dynamic_target(
    request: ObservationRequest, files: tuple[ExtractedFile, ...]
) -> ExtractedFile | None:
    """Which extracted file the workload actually runs.

    `request.target` names it by containment render (``"app.tar!/bin/cli"``).
    With no target named, this is unambiguous only when the scan produced a
    single file — a bare binary handed straight to `scan()`. For a container
    it is not: picking "the interesting one" out of an archive would be the
    scanner choosing what to execute, which is exactly what the
    caller-supplies-the-command decision rules out. So it returns `None` and
    the caller records a refusal naming the problem.
    """
    if request.target is not None:
        for extracted in files:
            if extracted.containment.render() == request.target:
                return extracted
        return None
    if len(files) == 1:
        return files[0]
    return None


def _dynamic_target_refusal(request: ObservationRequest, file_count: int) -> CoverageRecord:
    if request.target is not None:
        detail = f"no extracted file matches target {request.target!r}"
    else:
        detail = (
            f"the artifact expanded to {file_count} files and the request names no target; "
            "set ObservationRequest.target to the file to run"
        )
    return CoverageRecord(flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED, detail=detail)


def _dynamic_evidence(
    observation: DynamicObservation,
    *,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
) -> tuple[list[EvidenceRecord], int]:
    """Maps observed events onto evidence, returning `(records, unmapped)`.

    `to_evidence` returns `None` for an event that resolved neither an
    algorithm nor any protocol parameter. That is a real observation with no
    honest hypothesis type to carry it (see `normalize.py`), so it is
    counted rather than dropped silently — and counted rather than forced
    into a `CoverageFlag` that means something else.
    """
    records: list[EvidenceRecord] = []
    unmapped = 0
    for event in observation.events:
        record = to_evidence(
            event,
            evidence_id=_next_id(id_counter),
            artifact_path=artifact_path,
            containment_chain=containment,
        )
        if record is None:
            unmapped += 1
            continue
        records.append(record)
    return records, unmapped


def _run_dynamic_pass(
    request: ObservationRequest,
    *,
    artifact_path: Path,
    tmp_dir: Path,
    files: tuple[ExtractedFile, ...],
    static_evidence: tuple[EvidenceRecord, ...],
    id_counter: list[int],
    logger: Logger,
) -> tuple[list[EvidenceRecord], list[CoverageRecord], DynamicRunSummary]:
    """The dynamic pass, run **inside** the extraction lifetime.

    It has to be: `scan_artifact`'s ``with temp_dir_factory()`` block deletes
    the extraction tree on exit, so a workload planned against a finished
    `ScanResult` would point at paths that no longer exist.

    `sandbox_root` — the boundary `plan.build_plan` refuses to launch outside
    of — is the extraction tree for extracted content, and the artifact's own
    directory for a file handed directly to `scan()` (which `extract.py`
    reports with its original path, not a copy). The second case is a
    narrower promise than the first, and deliberately so: the user named that
    exact file to be scanned and named the command to run it with.
    """
    target = _dynamic_target(request, files)
    if target is None:
        return [], [_dynamic_target_refusal(request, len(files))], DynamicRunSummary.not_attempted()

    local_path = target.local_path
    sandbox_root = tmp_dir if local_path.is_relative_to(tmp_dir) else local_path.parent
    logger.debug("dynamic pass: observing %s", target.containment.render())

    observation = observe(
        request,
        artifact_path=local_path,
        sandbox_root=sandbox_root,
        evidence=static_evidence,
    )
    records, unmapped = _dynamic_evidence(
        observation,
        artifact_path=str(artifact_path),
        containment=target.containment.as_tuple(),
        id_counter=id_counter,
    )
    summary = (
        DynamicRunSummary.not_attempted()
        if observation.run is None
        else DynamicRunSummary.from_coverage(observation.run, unmapped_event_count=unmapped)
    )
    return records, list(observation.coverage), summary


def scan_artifact(
    path: Path,
    *,
    logger: Logger,
    temp_dir_factory: TempDirFactory,
    limits: ExtractLimits | None = None,
    dynamic: ObservationRequest | bool | None = None,
) -> ScanResult:
    """Extracts, routes, and analyzes every file reachable from ``path``,
    returning one aggregated :class:`ScanResult`. The only function this
    package's public ``scan()`` entry point calls.

    ``dynamic`` is opt-in and off by default: with ``None`` or ``False`` nothing here
    launches a process and the result is static. When ``True`` or an
    :class:`ObservationRequest` is supplied, the dynamic pass runs after
    static analysis and before the extraction tree is cleaned up."""
    resolved_limits = limits or ExtractLimits()
    resolved_dynamic = (
        ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,))
        if dynamic is True
        else (None if dynamic is False else dynamic)
    )
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    fingerprints: list[LibraryFingerprint] = []
    files_skipped: list[str] = []
    files_scanned = 0
    id_counter = [0]
    dedup = DedupCache()

    with temp_dir_factory() as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        extraction = extract_recursive(path, path.name, tmp_dir, resolved_limits)
        coverage.extend(extraction.coverage)

        # Every MANAGED_JVM-routed `.class` file is deferred into a group
        # keyed by its immediate containing archive (e.g. one `.jar`) rather
        # than analyzed in isolation — cross-class resolution needs sibling
        # classes, which a single extracted file can't provide on its own.
        jvm_groups: dict[tuple[str, ...], list[tuple[ExtractedFile, bytes]]] = {}
        # Same deferred-grouping reasoning as jvm_groups, applied to
        # classes.dex/classesN.dex — a multidex APK's dex files all need to
        # resolve through one shared androguard Analysis (see
        # dex_resolver.analyze_dex_group), not one at a time.
        dex_groups: dict[tuple[str, ...], list[tuple[ExtractedFile, bytes]]] = {}
        siblings_by_parent: dict[tuple[str, ...], list[ExtractedFile]] = {}

        for extracted_file in extraction.files:
            parent_key = extracted_file.containment.as_tuple()[:-1]
            siblings_by_parent.setdefault(parent_key, []).append(extracted_file)

            dedup_result = dedup.register(extracted_file.local_path, extracted_file.containment)
            if dedup_result.is_duplicate:
                logger.debug(
                    "skipping %s: duplicate of %s",
                    extracted_file.containment.render(),
                    dedup_result.first_seen.render(),
                )
                files_skipped.append(extracted_file.containment.render())
                continue

            files_scanned += 1
            plan = route(
                extracted_file.local_path, display_name=extracted_file.containment.render()
            )
            data = extracted_file.local_path.read_bytes()

            if AnalyzerTarget.MANAGED_JVM in plan.targets:
                jvm_groups.setdefault(parent_key, []).append((extracted_file, data))
                coverage.extend(plan.coverage)
                continue

            if AnalyzerTarget.MANAGED_DEX in plan.targets:
                dex_groups.setdefault(parent_key, []).append((extracted_file, data))
                coverage.extend(plan.coverage)
                continue

            file_evidence, file_coverage, file_fingerprints = _analyze_one_file(
                extracted_file, plan, data, str(path), tmp_dir, logger, id_counter
            )
            evidence.extend(file_evidence)
            coverage.extend(file_coverage)
            fingerprints.extend(file_fingerprints)

        for parent_key, group in jvm_groups.items():
            group_evidence, group_coverage, group_fingerprints = _analyze_managed_jvm_group(
                group, siblings_by_parent.get(parent_key, []), str(path), parent_key, id_counter
            )
            evidence.extend(group_evidence)
            coverage.extend(group_coverage)
            fingerprints.extend(group_fingerprints)

        for parent_key, dex_group in dex_groups.items():
            dex_evidence, dex_coverage = _analyze_managed_dex_group(
                dex_group, siblings_by_parent.get(parent_key, []), str(path), parent_key
            )
            evidence.extend(dex_evidence)
            coverage.extend(dex_coverage)

        # Still inside the extraction lifetime — see `_run_dynamic_pass`.
        if resolved_dynamic is not None:
            dyn_evidence, dyn_coverage, dynamic_summary = _run_dynamic_pass(
                resolved_dynamic,
                artifact_path=path,
                tmp_dir=tmp_dir,
                files=extraction.files,
                static_evidence=tuple(evidence),
                id_counter=id_counter,
                logger=logger,
            )
            evidence.extend(dyn_evidence)
            coverage.extend(dyn_coverage)
        else:
            dynamic_summary = None

    final_evidence = tuple(evidence)
    final_coverage = tuple(coverage)
    disabled_directives = _collect_disabled_algorithm_directives(final_evidence)
    return ScanResult(
        artifact_path=str(path),
        evidence=final_evidence,
        coverage=final_coverage,
        files_scanned=files_scanned,
        files_skipped=tuple(files_skipped),
        assets=correlate(final_evidence, final_coverage, tuple(fingerprints), disabled_directives),
        dynamic=dynamic_summary,
    )
