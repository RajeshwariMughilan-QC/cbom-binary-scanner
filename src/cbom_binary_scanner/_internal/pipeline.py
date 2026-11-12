"""Scan orchestrator: extract -> route -> analyse -> aggregate.

Per file: protector check, packer unpack-and-rescan, then N2 metadata,
N3/N3b constants and OID scanning, plus the managed, M4 and M5 analyzers.
Decision order and coverage flags: docs/pipeline.md.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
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
    CONFIDENCE_ORDER,
    NAME_ONLY_SYMBOL,
    SHARED_INITIAL_VALUE,
    CertificateMaterial,
    Confidence,
    CoverageFlag,
    CoverageRecord,
    CryptoParameters,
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
from cbom_binary_scanner._internal.managed import jar_metadata
from cbom_binary_scanner._internal.managed.cil_facts import cil_facts
from cbom_binary_scanner._internal.managed.cilfile import build_cil_methods_by_rid
from cbom_binary_scanner._internal.managed.class_reach import (
    android_entry_classes,
    class_reach,
    dotnet_class_infos,
    jvm_class_infos,
)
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
from cbom_binary_scanner._internal.managed.jvm_facts import jvm_facts
from cbom_binary_scanner._internal.managed.jvm_obfuscation import renaming_detail
from cbom_binary_scanner._internal.managed.native_delegation import find_native_delegations
from cbom_binary_scanner._internal.managed.reflection import analyze_reflection
from cbom_binary_scanner._internal.managed.resolver import analyze_managed_classes
from cbom_binary_scanner._internal.native.bignum_scanner import scan_bignum_constants
from cbom_binary_scanner._internal.native.binary_image import BinaryImage, ImageKind, read_image
from cbom_binary_scanner._internal.native.constants import scan_constants
from cbom_binary_scanner._internal.native.go_buildinfo import (
    GoBuildInfo,
    GoBuildInfoEncoding,
    GoDebugFinding,
    GoDebugSurface,
    read_build_info,
)
from cbom_binary_scanner._internal.native.go_pclntab import (
    GoCryptoKind,
    GoNames,
    GoSymbolHit,
    build_function_index,
    is_go_binary,
    read_go_names,
    scan_go_symbols,
    unrecognized_crypto_packages,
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
from cbom_binary_scanner._internal.params.bytecode_report import build_bytecode_report
from cbom_binary_scanner._internal.params.c_api import api_names as c_api_names
from cbom_binary_scanner._internal.params.c_api import c_crypto_imports
from cbom_binary_scanner._internal.params.dotnet_api import is_dotnet_crypto_api
from cbom_binary_scanner._internal.params.ghidra_runner import (
    GhidraOptions,
    callers_of,
    run_ghidra,
)
from cbom_binary_scanner._internal.params.jvm_api import is_jvm_crypto_api
from cbom_binary_scanner._internal.params.report import ParameterReport, build_report
from cbom_binary_scanner._internal.ports import Logger, TempDirFactory
from cbom_binary_scanner._internal.python.analyze import analyze_python_file
from cbom_binary_scanner._internal.python.reach import PythonUnit, python_reach
from cbom_binary_scanner._internal.python.resolver import nuitka_evidence
from cbom_binary_scanner._internal.result import ScanResult
from cbom_binary_scanner._internal.scripts import gem_metadata
from cbom_binary_scanner._internal.scripts.analyze import analyze_script_file
from cbom_binary_scanner._internal.scripts.detect import script_language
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
    """M5 per-file hook: native library fingerprints and the BouncyCastle manifest version.

    Both scans run on any input (native bytes or a jar's `MANIFEST.MF`); each
    finds nothing in the other kind. Evidence is created in `_promote_composition_hits`.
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
    """Resolved fingerprint capabilities -> LIBRARY_DECLARED evidence with a version."""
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
    """Place a byte offset in a section, virtual address and archive member (Phase L1).

    Falls back to the bare offset when the container format is not parsed.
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


def _name_from_go_functions(
    records: list[EvidenceRecord], data: bytes, names: GoNames | None
) -> list[EvidenceRecord]:
    """Name the function each placed hit falls in, using Go's `pclntab`.

    `pclntab` survives stripping. Only hits with an address are named; data
    addresses stay unnamed.
    """
    if names is None or names.pclntab is None:
        return records
    if not any(r.location.function is None and r.location.address is not None for r in records):
        return records
    index = build_function_index(data, names.pclntab)
    if index is None or not index.addresses_are_absolute:
        return records
    named: list[EvidenceRecord] = []
    for record in records:
        location = record.location
        if location.function is None and location.address is not None:
            function = index.function_at(location.address)
            if function is not None:
                record = replace(record, location=replace(location, function=function.name))
        named.append(record)
    return named


def _locate_go_function(data: bytes, image: BinaryImage | None, hit: GoSymbolHit) -> Location:
    """File offset and section of a Go package hit's first function, from its `functab` address.

    `hit.offset` points at `pclntab` itself, so it is not used as the finding's offset.
    """
    if hit.address is None or image is None:
        return Location(function=hit.function)
    offset = image.address_to_offset(hit.address, 1)
    if offset is None:
        return Location(function=hit.function, address=hit.address)
    placed = _locate(data, offset)
    return replace(placed, function=hit.function, address=hit.address)


def _promote_go_symbol_hits(
    data: bytes,
    names: GoNames | None,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
) -> tuple[list[EvidenceRecord], list[CoverageRecord]]:
    """Go names (gc `pclntab`, or gccgo symbols/export data) -> evidence (dossier 0002).

    One record per crypto package, not per function; `function_count` keeps the
    count and `Location.function` names a recovered symbol.
    """
    records: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []

    hits = scan_go_symbols(data, names)
    unrecognized: tuple[str, ...] = ()
    if names is not None:
        info = read_build_info(data)
        main = info.main_module.path if info is not None and info.main_module else None
        unrecognized = unrecognized_crypto_packages(names, main_module=main)
    if unrecognized:
        shown = ", ".join(unrecognized[:20])
        more = f" (+{len(unrecognized) - 20} more)" if len(unrecognized) > 20 else ""
        coverage.append(
            CoverageRecord(
                CoverageFlag.GO_UNRECOGNIZED_CRYPTO_PACKAGE,
                detail=f"{len(unrecognized)} crypto-looking packages no rule maps: {shown}{more}",
            )
        )
    if not hits:
        # "Go binary we could not read" and "not a Go binary" are different
        # claims, and only the first is a coverage gap.
        if names is None and is_go_binary(data):
            coverage.append(
                CoverageRecord(
                    CoverageFlag.GO_BUILDINFO_STRIPPED,
                    detail="Go build metadata present but no Go names readable "
                    "(pclntab obfuscated or an unsupported format version, or a "
                    "stripped gccgo build without export data)",
                )
            )
        return records, coverage

    image = read_image(data)
    for hit in hits:
        records.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment,
                location=_locate_go_function(data, image, hit),
                algorithm=SpecificAlgorithm(name=hit.registry_ref),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N2_METADATA,
                confidence=score(SpecificAlgorithmTier.N2_METADATA, 0),
                operation=hit.operation,
                parameters=CryptoParameters(mode=hit.mode),
                reachability=_GO_LINKED,
                detection_method=(
                    f"go-{hit.source.value}:{hit.package}:{hit.function_count}-functions"
                ),
                library=hit.package,
            )
        )

    sources = ", ".join(sorted({hit.source.value for hit in hits}))
    coverage.append(
        CoverageRecord(
            CoverageFlag.GO_STDLIB_FINGERPRINTS,
            detail=(
                f"{len(hits)} crypto packages recovered from {sources}; "
                f"{sum(1 for h in hits if h.kind is GoCryptoKind.ASYMMETRIC)} asymmetric, "
                f"{sum(1 for h in hits if h.kind is GoCryptoKind.POST_QUANTUM)} post-quantum"
            ),
        )
    )
    return records, coverage


def _promote_go_build_info(
    data: bytes,
    names: GoNames | None,
    artifact_path: str,
    containment: tuple[str, ...],
    id_counter: list[int],
) -> tuple[list[EvidenceRecord], list[CoverageRecord], list[LibraryFingerprint]]:
    """Go `buildinfo` -> dependency versions and build crypto policy (dossier 0003).

    - `DefaultGODEBUG`: non-default crypto settings become `M4_MATERIAL` at
      VERY_HIGH. The table says how each setting maps (`tls3des=1` enables,
      `tlsmlkem=0` disables). A setting counts only if the code it governs is
      linked into the binary.
    - `dep` lines: exact module versions, emitted as `LibraryFingerprint`
      so they corroborate M5.
    """
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    fingerprints: list[LibraryFingerprint] = []

    info = read_build_info(data)
    if info is None:
        return evidence, coverage, fingerprints

    location = Location(offset=info.offset)

    if info.encoding is GoBuildInfoEncoding.POINTER and info.toolchain is None:
        # Pre-1.18 stores virtual addresses of the strings. They are followed
        # through ELF segments and PE sections; where the image model cannot
        # map them (Mach-O, a damaged header), say so rather than let an
        # unreadable build look like one with nothing in it.
        coverage.append(
            CoverageRecord(
                CoverageFlag.GO_BUILDINFO_STRIPPED,
                detail=(
                    "Go buildinfo uses the pre-1.18 pointer encoding and its addresses "
                    "could not be mapped; toolchain version, dependencies and build "
                    "settings not recovered"
                ),
            )
        )
        return evidence, coverage, fingerprints

    for finding in info.godebug:
        if not _governed_code_linked(finding, names):
            continue  # still listed, marked, in the coverage detail below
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
            detail=_go_build_detail(info, names),
        )
    )
    return evidence, coverage, fingerprints


def _go_build_detail(info: GoBuildInfo, names: GoNames | None) -> str:
    """Build summary, including non-algorithm settings (cert parsing, RNG seeding)."""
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
    # complete regardless of which ones minted an asset — including a setting
    # whose governed code is not linked, which is policy but not inventory.
    notes = [
        f"{f.setting}={f.value} ({f.meaning}"
        + ("" if not f.governs or _governed_code_linked(f, names) else "; governed code not linked")
        + ")"
        for f in info.godebug
    ]
    if notes:
        parts.append("non-default crypto settings: " + "; ".join(notes))
    return "; ".join(parts)


def _governed_code_linked(finding: GoDebugFinding, names: GoNames | None) -> bool:
    """True if the stdlib code that `finding`'s setting governs is in the binary.

    Unknown names (scrambled `pclntab`) cannot confirm it."""
    return names is not None and any(names.links(code) for code in finding.governs)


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
    """Mark OID records no other tier corroborates as compiled-in-table only (W7, dossier 0010).

    Names are compared ignoring case, punctuation and key size (`aes-128-cbc`
    matches `aes-cbc`). Returns the rewritten names, sorted. Modifies in place."""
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


# Go runtime packages that implement a crypto primitive for the runtime's own use: every Go
# 1.22+ binary carries ChaCha8 as the runtime's random generator (`math/rand/v2`, map seeds).
_GO_RUNTIME_CRYPTO = {
    "internal/chacha8rand.": "Go runtime random generator (internal/chacha8rand)",
}


def _go_runtime_provided(records: list[EvidenceRecord]) -> list[EvidenceRecord]:
    """Findings inside a Go runtime package are the runtime's, not the application's: kept
    and marked runtime-provided (dossier 0028, decision 2)."""
    out = []
    for record in records:
        symbol = record.location.function or ""
        name = next((n for p, n in _GO_RUNTIME_CRYPTO.items() if symbol.startswith(p)), None)
        if name is not None and record.provided_by is None:
            record = replace(
                record, provided_by=ProvidedBy(name=name, ecosystem="golang", scope="runtime")
            )
        out.append(record)
    return out


# A SHA-2 initial value proves only "this family or the hash that shares it" (RFC 7693 2.6;
# BLAKE3 reuses SHA-256's too). It is withdrawn only when the file shows a hash that shares
# it (BLAKE2, BLAKE3, Argon2's BLAKE2b, or the value's own symbol names BLAKE) and nothing else
# of the SHA-2 family: round constants, an API name, a library. The sharer must be seen:
# CRYPTOGAMS assembly (OpenSSL, LibreSSL, ring) stores K256/K512 interleaved, which the table
# profile does not match, so "no round constants found" alone also dropped real SHA-2.
_IV_SHARERS = ("blake2", "blake3", "argon2")
_SHARED_IV_FAMILY = {
    "sha-256": frozenset({"sha-256", "sha-224"}),
    "sha-512": frozenset({"sha-512", "sha-384", "sha-512/224", "sha-512/256"}),
}


def _mark_shared_iv_only(evidence: list[EvidenceRecord]) -> list[str]:
    """Mark SHA-256/SHA-512 records whose only basis is the shared initial value (dossier
    0028). Returns the marked names, sorted. Modifies in place."""
    other = {
        hypothesis_name(r.hypothesis).lower()
        for r in evidence
        if not (r.detection_method or "").startswith("yara:initial_hash")
    }
    sharer_seen = any(n.startswith(_IV_SHARERS) for n in other)
    marked: set[str] = set()
    for index, record in enumerate(evidence):
        name = hypothesis_name(record.hypothesis).lower()
        family = _SHARED_IV_FAMILY.get(name)
        if family is None or not (record.detection_method or "").startswith("yara:initial_hash"):
            continue
        own_symbol = (record.location.function or "").lower()
        if family & other or not (sharer_seen or "blake" in own_symbol):
            continue
        evidence[index] = replace(record, finding_type=SHARED_INITIAL_VALUE)
        marked.add(name)
    return sorted(marked)


_NAME_CHANNELS = ("api-symbol:", "symbol-rule:")


def _is_openssl_provider(data: bytes) -> bool:
    """A loadable OpenSSL 3 provider: a shared object exporting `OSSL_provider_init`."""
    image = read_image(data)
    if image is None:
        return False
    exported = {e.name for e in image.exports}
    exported |= {s.name for s in image.dynsym if s.is_defined_here}
    return "OSSL_provider_init" in exported


def _mark_name_only(evidence: list[EvidenceRecord], data: bytes) -> list[str]:
    """Mark a name finding that is a program's own function and nothing else (dossier 0028).

    `aes_encrypt` defined in an executable, not imported, exported or dynamic, the one name
    for its algorithm, with no constant, instruction or version string for that algorithm
    anywhere in the file, is a name, not an implementation. A statically linked library
    brings many names and its tables; an import names a library that implements it. Only a
    linked ELF or PE image's static symbol table can say which names are its own. Returns
    the marked names, sorted. Modifies in place."""
    image = read_image(data)
    if image is None or image.kind not in (ImageKind.EXECUTABLE, ImageKind.SHARED):
        return []
    own = {s.name for s in image.symtab if s.is_defined_here}
    interface = (
        {s.name for s in image.dynsym}
        | {i.name for i in image.imports if i.name}
        | {e.name for e in image.exports}
    )
    corroborated = {
        _base_key(hypothesis_name(r.hypothesis))
        for r in evidence
        if not (r.detection_method or "").startswith(_NAME_CHANNELS)
    }
    marked: set[str] = set()
    for index, record in enumerate(evidence):
        method = record.detection_method or ""
        if not method.startswith(_NAME_CHANNELS) or " (+" in method:
            continue  # not a name, or several names for the algorithm
        name = method.split(":", 1)[1]
        if name not in own or name in interface or name.startswith("_Z") or "::" in name:
            continue
        if _base_key(hypothesis_name(record.hypothesis)) in corroborated:
            continue
        evidence[index] = replace(record, finding_type=NAME_ONLY_SYMBOL)
        marked.add(name)
    return sorted(marked)


def analyze_artifact_config(
    data: bytes,
    artifact_path: str,
    containment_chain: tuple[str, ...],
    local_path: Path | None = None,
) -> ArtifactConfigResult:
    """M4 per-file hook: certificates, keystores, keys and config files.

    Runs on every file regardless of routing; its content sniff exits early
    for unrelated files."""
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
    """Turn M4 findings into `EvidenceRecord`s.

    - Certificates, keys, protocol configs: `M4_MATERIAL` at VERY_HIGH.
    - Spring Security encoders: `DECLARATION_USAGE`."""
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
    """Evidence for the algorithms each configured cipher suite names.

    - Resolved via `x1/ciphersuites.py` under any of its three spellings.
    - Tier `DECLARATION_USAGE`: configured means willing to negotiate, not used.
    - Unknown strings yield nothing. This matters for `java.security`, whose
      entries are disabled algorithms; parsing them would invert their meaning.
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
    """Disabled-algorithm entries from `java.security` findings only, for rule 3.

    Other `ProtocolConfig`s are selections, not prohibitions."""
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

    native_start = len(evidence)
    metadata_result = analyze_native_metadata(data, artifact_path, containment.as_tuple())
    coverage.extend(metadata_result.coverage)

    # Built once per artifact: `libcrypto.a` has ~1,400 members and yields
    # 2,187 findings, so resolving each one independently would re-walk the
    # symbol tables thousands of times.
    symbols = build_symbol_index(data)
    xrefs = deferred_xref_index(data)
    # N2 reports the offset of the name or instruction it matched; placing it
    # is what turns "somewhere in this file" into a section, an address and,
    # where a symbol table says so, a function.
    evidence.extend(
        replace(r, location=_locate(data, r.location.offset, symbols, xrefs))
        if r.location.offset is not None
        else r
        for r in metadata_result.evidence
    )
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

    # Read once: the package mapping and the GODEBUG check both need them.
    go_names = read_go_names(data)
    evidence[native_start:] = _go_runtime_provided(
        _name_from_go_functions(evidence[native_start:], data, go_names)
    )
    go_evidence, go_coverage = _promote_go_symbol_hits(
        data, go_names, artifact_path, containment.as_tuple(), id_counter
    )
    evidence.extend(go_evidence)
    coverage.extend(go_coverage)

    build_evidence, build_coverage, build_fingerprints = _promote_go_build_info(
        data, go_names, artifact_path, containment.as_tuple(), id_counter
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

    shared_iv = _mark_shared_iv_only(evidence)
    if shared_iv:
        coverage.append(
            CoverageRecord(CoverageFlag.SHARED_INITIAL_VALUE_ONLY, detail=", ".join(shared_iv))
        )
    if _is_openssl_provider(data):
        # An OpenSSL provider module (oqs-provider, dossier 0025 decision 3): the algorithms it
        # names are what it provides to applications, not a use of its own.
        evidence[native_start:] = [
            replace(r, provider_internal=True) for r in evidence[native_start:]
        ]
    name_only = _mark_name_only(evidence, data)
    if name_only:
        coverage.append(
            CoverageRecord(CoverageFlag.NAME_ONLY_CRYPTO_SYMBOLS, detail=", ".join(name_only))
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
    parameter_reports: list[ParameterReport] | None = None,
    python_units: list[tuple[str, PythonUnit, list[ParameterReport]]] | None = None,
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
    if jar_metadata.is_jar_metadata(extracted.containment.render()):
        # `pom.properties`, `web.xml`: config-shaped by name, but known bookkeeping, so not a
        # config the scanner failed to read (managed/jar_metadata.py).
        config_coverage = [
            c for c in config_coverage if c.flag is not CoverageFlag.ARTIFACT_CONFIG_NOT_RECOGNIZED
        ]
    evidence.extend(config_evidence)
    coverage.extend(config_coverage)

    if AnalyzerTarget.NATIVE in plan.targets:
        native_evidence, native_coverage, native_fingerprints = _analyze_native_bytes(
            data, artifact_path, extracted.containment, tmp_dir, logger, id_counter
        )
        runtime = extracted.runtime
        compiled = nuitka_evidence(
            data,
            artifact_path=artifact_path,
            containment=extracted.containment.as_tuple(),
            next_id=lambda: _next_id(id_counter),
        )
        if compiled is not None:  # a Nuitka-compiled program: its candidates (dossier 0024)
            runtime = runtime or "nuitka"
            evidence.extend(compiled[0])
            coverage.append(
                CoverageRecord(
                    CoverageFlag.PYTHON_COMPILED_CANDIDATES,
                    detail=f"{extracted.containment.render()}: {compiled[1]}",
                )
            )
        if runtime:  # part of a Python bundle (dossier 0024, decision 5)
            native_evidence = _runtime_provided(native_evidence, runtime)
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
            if parameter_reports is not None:  # call-site parameters (dossier 0023)
                unit = "!/".join(containment_chain) or Path(artifact_path).name
                report = build_bytecode_report(
                    unit, cil_facts(cil_methods), is_dotnet_crypto_api, "dotnet"
                )
                callers = {f.caller for f in report.findings}  # reached? (dossier 0027)
                if callers:
                    infos, owner_of = dotnet_class_infos(metadata, cil_methods)
                    reach = class_reach(infos, callers, owner_of=owner_of)
                    report = replace(report, reach=reach)
                parameter_reports.append(report)

    if AnalyzerTarget.MANAGED_PYTHON in plan.targets:  # .pyc / .py (dossier 0024)
        containment_chain = extracted.containment.as_tuple()
        python_result = analyze_python_file(
            data,
            member=containment_chain[-1] if containment_chain else extracted.local_path.name,
            module=extracted.module,
            is_package=extracted.containment.as_tuple()[-1].endswith("/__init__.pyc"),
            bundled=bool(extracted.runtime),
            artifact_path=artifact_path,
            containment=containment_chain,
            next_id=lambda: _next_id(id_counter),
            entry=extracted.entry,
        )
        evidence.extend(python_result.evidence)
        coverage.extend(python_result.coverage)
        if parameter_reports is not None:
            parameter_reports.extend(python_result.reports)
        if python_units is not None and python_result.unit is not None:
            # One bundle is one program: its members share the executable's chain entry.
            program = containment_chain[0] if extracted.runtime and containment_chain else ""
            key = program or "!/".join(containment_chain) or extracted.local_path.name
            python_units.append((key, python_result.unit, python_result.reports))

    if AnalyzerTarget.SCRIPT in plan.targets:  # JavaScript / PHP / Ruby source (dossier 0034)
        containment_chain = extracted.containment.as_tuple()
        member = containment_chain[-1] if containment_chain else extracted.local_path.name
        language = script_language(member.rsplit("/", 1)[-1], data[:65536]) or ""
        script_result = analyze_script_file(
            data,
            language=language,
            member=member,
            artifact_path=artifact_path,
            containment=containment_chain,
            next_id=lambda: _next_id(id_counter),
        )
        evidence.extend(script_result.evidence)
        coverage.extend(script_result.coverage)
        if parameter_reports is not None:
            parameter_reports.extend(script_result.reports)

    return evidence, coverage, fingerprints


def _with_python_reach(
    reports: list[ParameterReport],
    units: list[tuple[str, PythonUnit, list[ParameterReport]]],
) -> list[ParameterReport]:
    """Each Python report with its callers' reachability, computed over the whole program it
    belongs to -- a bundle's modules together, a loose file alone (python/reach.py, 0027)."""
    programs: dict[str, list[tuple[PythonUnit, list[ParameterReport]]]] = {}
    for key, unit, unit_reports in units:
        programs.setdefault(key, []).append((unit, unit_reports))
    verdicts: dict[int, ParameterReport] = {}
    for members in programs.values():
        program_reports = [r for _, rs in members for r in rs]
        callers = {f.caller for r in program_reports for f in r.findings}
        if not callers:
            continue
        reach = python_reach([u for u, _ in members], callers)
        for report in program_reports:
            mine = {f.caller: reach[f.caller] for f in report.findings if f.caller in reach}
            verdicts[id(report)] = replace(report, reach=mine)
    return [verdicts.get(id(r), r) for r in reports]


_RUNTIME_NAMES = {
    "pyinstaller": "CPython runtime and native libraries bundled by PyInstaller",
    "nuitka": "CPython runtime and native libraries linked by Nuitka",
}


def _runtime_provided(records: list[EvidenceRecord], runtime: str) -> list[EvidenceRecord]:
    """Native findings inside a Python bundle are the interpreter's and its bundled libraries'
    (`_hashlib`, `_ssl`, libcrypto, HACL* in libpython), not the application's: kept, and
    marked runtime-provided (dossier 0024, decision 5). The application's algorithms come from
    its bytecode or constants."""
    provider = ProvidedBy(
        name=_RUNTIME_NAMES.get(runtime, runtime), ecosystem="python", scope="runtime"
    )
    return [
        replace(
            r,
            provided_by=provider
            if r.provided_by is None
            else replace(r.provided_by, scope="runtime"),
        )
        for r in records
    ]


def _expected_library_basenames(library_names: tuple[str, ...]) -> set[str]:
    """Possible on-disk filenames for a `System.loadLibrary`/`System.load` name, across platforms.

    Used to check for a sibling file; shared by JVM and DEX delegations."""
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
_CLASSFILE_MAGIC = b"\xca\xfe\xba\xbe"


def _find_manifest_sibling(siblings: list[ExtractedFile]) -> ExtractedFile | None:
    """The jar's `META-INF/MANIFEST.MF`, found among siblings in the same parent archive."""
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
    parameter_reports: list[ParameterReport] | None = None,
) -> tuple[list[EvidenceRecord], list[CoverageRecord], list[LibraryFingerprint]]:
    """Analyse all `.class` files from one archive together.

    The cross-class resolver and native-delegation detector need sibling classes.
    `id_counter` is the scan-wide counter, so `pipeline-N` ids never collide."""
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

    renamed = renaming_detail([c.this_class for c in classes])
    if renamed is not None:
        unit = "!/".join(containment_chain) or Path(artifact_path).name
        coverage.append(CoverageRecord(CoverageFlag.OBFUSCATION, detail=f"{unit}: {renamed}"))

    resolver_result = analyze_managed_classes(classes, artifact_path, containment_chain)
    evidence.extend(resolver_result.evidence)
    coverage.extend(resolver_result.coverage)
    if parameter_reports is not None:  # call sites, in the report Go and C use (dossier 0023)
        unit = "!/".join(containment_chain) or Path(artifact_path).name
        report = build_bytecode_report(unit, jvm_facts(classes), is_jvm_crypto_api)
        callers = {f.caller for f in report.findings}  # reached from the jar's roots? (0027)
        if callers:
            report = replace(report, reach=class_reach(jvm_class_infos(classes), callers))
        parameter_reports.append(report)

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
    parameter_reports: list[ParameterReport] | None = None,
) -> tuple[list[EvidenceRecord], list[CoverageRecord]]:
    """Analyse all `classes*.dex` from one archive in one androguard `Analysis`.

    The DEX counterpart of `_analyze_managed_jvm_group`."""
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
    manifests = [s for s in siblings if s.containment.as_tuple()[-1:] == ("AndroidManifest.xml",)]
    entries = (
        android_entry_classes(manifests[0].local_path.read_bytes()) if manifests else frozenset()
    )
    result = analyze_dex_group(dex_blobs, artifact_path, containment_chain, entries)
    evidence.extend(result.evidence)
    coverage.extend(result.coverage)
    if parameter_reports is not None:  # call sites, in the report Go and C use (dossier 0023)
        unit = "!/".join(containment_chain) or Path(artifact_path).name
        report = build_bytecode_report(unit, result.facts, is_jvm_crypto_api)
        callers = {f.caller for f in report.findings}  # reached from the manifest? (0027)
        if callers and result.class_infos:
            report = replace(report, reach=class_reach(result.class_infos, callers))
        parameter_reports.append(report)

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
    """The extracted file the workload runs, or `None`.

    `request.target` names it by containment path (`app.tar!/bin/cli`). With no
    target, only a single-file scan is unambiguous; the scanner never picks an
    executable from an archive itself.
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
    """Map observed events to evidence. Returns `(records, unmapped)`.

    Events with no algorithm or protocol parameter are counted, not dropped.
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
    """Run the dynamic pass inside the extraction lifetime, before temp files are deleted.

    `sandbox_root` is the extraction tree, or the artifact's own directory when a
    single file was scanned directly.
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


def _run_ghidra_pass(
    options: GhidraOptions | None,
    files: Sequence[ExtractedFile],
    logger: Logger,
) -> tuple[tuple[ParameterReport, ...], list[CoverageRecord]]:
    """Call-site parameters for every Go binary, and every native binary that imports the C
    crypto API (OpenSSL, Windows CNG / CryptoAPI / Schannel, mbedTLS / PSA: params/c_api.py,
    dossiers 0020-0022), through Ghidra.

    Without `options` nothing runs, and each such binary carries an informational coverage
    record saying its parameters were not analysed; with them, a run that could not happen is a
    coverage gap. A native binary that contains the C API without importing it (the library
    itself, or a static link) is recorded as not analysed: its calls are not told apart from
    the library's own (workstream W7)."""
    reports: list[ParameterReport] = []
    coverage: list[CoverageRecord] = []
    for extracted in files:
        try:
            data = extracted.local_path.read_bytes()
        except OSError:
            continue
        language = "go" if is_go_binary(data) else ""
        abi: frozenset[str] = frozenset()  # mbedTLS release family (dossier 0022)
        if not language:
            imports = c_crypto_imports(data)
            if imports is None or not (imports.imported or imports.defined):
                continue
            if not imports.imported:
                coverage.append(
                    CoverageRecord(
                        CoverageFlag.PARAMETERS_NOT_ANALYZED,
                        detail=f"{extracted.containment.render()}: defines the C crypto API "
                        "but imports none of it (the library, or a static link): call-site "
                        "parameters are read only for calls into an imported library",
                    )
                )
                continue
            language = "c"
            abi = imports.abi
        label = extracted.containment.render()
        if options is None:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.PARAMETERS_NOT_ANALYZED,
                    detail=f"{label}: call-site parameters need --ghidra",
                )
            )
            continue
        logger.info("ghidra: %s", label)
        if language == "c":
            run = run_ghidra(extracted.local_path, callers_of(c_api_names(), options))
            report = build_report(label, run, None, "c", abi)
        else:
            info = read_build_info(data)
            run = run_ghidra(extracted.local_path, options)
            report = build_report(label, run, info.toolchain if info is not None else None)
        logger.info(
            "ghidra: %s %s in %.0fs, %d parameters",
            label,
            run.status + (" (cached)" if run.cached else ""),
            run.seconds,
            len(report.findings),
        )
        reports.append(report)
        if run.status != "ok":
            coverage.append(
                CoverageRecord(
                    CoverageFlag.PARAMETER_ANALYSIS_FAILED, detail=f"{label}: {run.detail}"
                )
            )
    return tuple(reports), coverage


def scan_artifact(
    path: Path,
    *,
    logger: Logger,
    temp_dir_factory: TempDirFactory,
    limits: ExtractLimits | None = None,
    dynamic: ObservationRequest | bool | None = None,
    ghidra: GhidraOptions | None = None,
) -> ScanResult:
    """Extract, route and analyse every file under `path`; return one `ScanResult`.

    `dynamic` is off by default and launches nothing. With `True` or an
    `ObservationRequest`, the dynamic pass runs after static analysis.

    `ghidra` is off by default too. With `GhidraOptions`, every Go binary and every native
    binary importing the C crypto API also goes through Ghidra headless for call-site
    parameters (`params/`); see `_run_ghidra_pass`."""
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
        # Bytecode call-site parameters (no Ghidra needed): always on, like the bytecode scan.
        bytecode_reports: list[ParameterReport] = []
        python_units: list[tuple[str, PythonUnit, list[ParameterReport]]] = []
        # Same deferred-grouping reasoning as jvm_groups, applied to
        # classes.dex/classesN.dex — a multidex APK's dex files all need to
        # resolve through one shared androguard Analysis (see
        # dex_resolver.analyze_dex_group), not one at a time.
        dex_groups: dict[tuple[str, ...], list[tuple[ExtractedFile, bytes]]] = {}
        siblings_by_parent: dict[tuple[str, ...], list[ExtractedFile]] = {}
        expanded_archives = {f.containment.as_tuple()[:-1] for f in extraction.files}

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
            if extracted_file.containment.as_tuple() in expanded_archives:
                # An archive the extractor opened (a gem's `data.tar.gz`, a tarball in a
                # tarball): its members are analysed, so it was read, not unrecognised.
                plan = replace(
                    plan,
                    coverage=tuple(
                        c for c in plan.coverage if c.flag is not CoverageFlag.UNRECOGNIZED_FORMAT
                    ),
                )
            data = extracted_file.local_path.read_bytes()

            if AnalyzerTarget.MANAGED_JVM in plan.targets:
                if not data.startswith(_CLASSFILE_MAGIC) and (
                    extracted_file.containment.as_tuple() in expanded_archives
                ):
                    # A nested jar the extractor already opened: its classes are analysed
                    # as members. Parsing the zip itself as a class was a false parse-failure gap.
                    continue
                jvm_groups.setdefault(parent_key, []).append((extracted_file, data))
                coverage.extend(plan.coverage)
                continue

            if AnalyzerTarget.MANAGED_DEX in plan.targets:
                dex_groups.setdefault(parent_key, []).append((extracted_file, data))
                coverage.extend(plan.coverage)
                continue

            file_evidence, file_coverage, file_fingerprints = _analyze_one_file(
                extracted_file,
                plan,
                data,
                str(path),
                tmp_dir,
                logger,
                id_counter,
                bytecode_reports,
                python_units,
            )
            evidence.extend(file_evidence)
            coverage.extend(file_coverage)
            fingerprints.extend(file_fingerprints)

        for parent_key, group in jvm_groups.items():
            group_evidence, group_coverage, group_fingerprints = _analyze_managed_jvm_group(
                group,
                siblings_by_parent.get(parent_key, []),
                str(path),
                parent_key,
                id_counter,
                bytecode_reports,
            )
            evidence.extend(group_evidence)
            coverage.extend(group_coverage)
            fingerprints.extend(group_fingerprints)

        libraries = _bundled_jvm_libraries(siblings_by_parent)
        fingerprints.extend(libraries)
        fingerprints.extend(
            fp
            for f in extraction.files
            if f.containment.parts[-1:] == (gem_metadata.METADATA,)
            and gem_metadata.is_gem_member(f.containment.as_tuple())
            for fp in [gem_metadata.library_from_metadata(f.local_path.read_bytes())]
            if fp is not None
        )

        for parent_key, dex_group in dex_groups.items():
            dex_evidence, dex_coverage = _analyze_managed_dex_group(
                dex_group,
                siblings_by_parent.get(parent_key, []),
                str(path),
                parent_key,
                bytecode_reports,
            )
            evidence.extend(dex_evidence)
            coverage.extend(dex_coverage)

        evidence = _unique_evidence_ids(evidence)

        # Needs the extracted files on disk, so inside the extraction lifetime too.
        parameter_reports, parameter_coverage = _run_ghidra_pass(ghidra, extraction.files, logger)
        coverage.extend(parameter_coverage)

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
        parameters=parameter_reports + tuple(_with_python_reach(bytecode_reports, python_units)),
        libraries=_library_inventory(fingerprints),
    )


def _unique_evidence_ids(evidence: list[EvidenceRecord]) -> list[EvidenceRecord]:
    """Each record with an id no earlier record has.

    Producers number per unit (`m2-1` restarts for every jar, `m2-dotnet-cil-1` for every
    assembly), so two jars in one war both had an `m2-1`, and the CBOM compiler's id lookup
    then gave one jar's finding the other's parameters (RSA reported with AES's GCM mode)."""
    seen: set[str] = set()
    out: list[EvidenceRecord] = []
    for record in evidence:
        new_id, n = record.evidence_id, 1
        while new_id in seen:
            n += 1
            new_id = f"{record.evidence_id}~{n}"
        seen.add(new_id)
        out.append(record if new_id == record.evidence_id else replace(record, evidence_id=new_id))
    return out


def _bundled_jvm_libraries(
    siblings_by_parent: dict[tuple[str, ...], list[ExtractedFile]],
) -> list[LibraryFingerprint]:
    """Libraries each extracted archive declares in its `META-INF/` (managed/jar_metadata.py).

    The scanned file's own members sit under a one-part parent key; deeper keys are nested
    archives (`WEB-INF/lib/x.jar`), whose manifest names the library they are."""
    found: list[LibraryFingerprint] = []
    for parent_key, siblings in siblings_by_parent.items():
        members = [
            (s.containment.parts[-1], s.local_path)
            for s in siblings
            if s.containment.parts
            and (
                s.containment.parts[-1] == jar_metadata.MANIFEST
                or jar_metadata.is_pom_properties(s.containment.parts[-1])
            )
        ]
        if not members:
            continue
        found.extend(
            jar_metadata.bundled_libraries(
                [(member, local.read_bytes()) for member, local in members],
                archive_is_subject=len(parent_key) <= 1,
            )
        )
    return found


def _library_inventory(
    fingerprints: list[LibraryFingerprint],
) -> tuple[LibraryFingerprint, ...]:
    """Every library found, once per (ecosystem, name, version), most confident first.

    A versioned entry makes an unversioned one of the same name redundant."""
    best: dict[tuple[str, str, str | None], LibraryFingerprint] = {}
    for fp in fingerprints:
        key = (fp.ecosystem, fp.name, fp.version)
        rank = CONFIDENCE_ORDER.index
        if key not in best or rank(fp.confidence) > rank(best[key].confidence):
            best[key] = fp
    versioned = {(e, n) for e, n, v in best if v is not None}
    kept = [fp for (e, n, v), fp in best.items() if v is not None or (e, n) not in versioned]
    return tuple(sorted(kept, key=lambda fp: (fp.ecosystem, fp.name.lower(), fp.version or "")))
