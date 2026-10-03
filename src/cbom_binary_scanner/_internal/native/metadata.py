"""N2 orchestrator: turns the raw signals from elf.py / pe_imports.py /
hardware.py / api_markers.py into typed :class:`EvidenceRecord`\\ s and
:class:`CoverageRecord`\\ s, following QDrishti's proven pattern of always
flagging a native-lens result as presence-only (``NATIVE_PRESENCE`` +
``NATIVE_USAGE_NOT_ANALYZED``) — this lens sees linked libraries, imports,
and instruction bytes at rest, never execution.

**Scope of what becomes an `EvidenceRecord` vs. what stays a coverage flag,
and why:** `N2_METADATA` is a `SpecificAlgorithmTier` member (architecture
doc §7 rates N2 "very high precision"), so every `EvidenceRecord` this
module builds must honestly name *one* algorithm. Hardware instructions
genuinely support that (AES-NI implies AES). API markers now resolve via
`api_markers.py`'s profile-derived map — a symbol unique to one profile
(`RSA_generate_key_ex` -> the `rsa` profile) becomes algorithm evidence
named after that profile's `registry_ref`; a symbol claimed by no single
profile, or one of the explicitly-ambiguous families (`BIGNUM_MODEXP`:
handoff doc §7.4, "almost nothing but asymmetric crypto calls modexp",
true, but not *which* asymmetric algorithm), is named honestly as such
(`"asymmetric (unspecified — modexp API only)"`) rather than guessed or
silently dropped — refusing to over-specify (architecture §7, the same
principle N5 is schema-restricted for) applies here too, just expressed as
data (which family a marker belongs to) rather than the type system, since
the type-level guard only distinguishes family-vs-specific, not
specific-but-uncertain-which-one.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.native.api_markers import ApiFamily, find_api_markers
from cbom_binary_scanner._internal.native.cng_literals import find_cng_algorithms
from cbom_binary_scanner._internal.native.elf import parse_elf
from cbom_binary_scanner._internal.native.hardware import detect_hardware_crypto
from cbom_binary_scanner._internal.native.macho import (
    MachOInfo,
    lief_available,
    looks_like_macho,
    parse_macho,
)
from cbom_binary_scanner._internal.native.pe_imports import parse_pe_imports
from cbom_binary_scanner._internal.native.placement import executable_bytes
from cbom_binary_scanner._internal.native.symbol_rules import attribute_symbol_table
from cbom_binary_scanner._internal.native.symbol_table import symbol_table

_CRYPTO_LIBRARY_NAME_MARKERS = (
    "ssl",
    "crypto",
    "sodium",
    "mbedtls",
    "wolfssl",
    "gcrypt",
    "nettle",
    "bcrypt",
    "ncrypt",
)

_AMBIGUOUS_ASYMMETRIC_NAME = "asymmetric (unspecified — modexp API only)"

# Below this many matching instructions a family is not reported. Measured:
# one VEX match was enough for 18/20 random 4 MiB buffers to "contain AES-NI",
# and for msiexec.exe's .rsrc to. A real AES-128 issues ten round instructions.
_MIN_HARDWARE_INSTRUCTION_HITS = 4


@dataclass(frozen=True)
class NativeMetadataResult:
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"n2-{counter[0]}"


def analyze_native_metadata(
    data: bytes, artifact_path: str, containment_chain: tuple[str, ...]
) -> NativeMetadataResult:
    id_counter = [0]
    location = Location()
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = [
        CoverageRecord(CoverageFlag.NATIVE_PRESENCE),
        CoverageRecord(CoverageFlag.NATIVE_USAGE_NOT_ANALYZED),
    ]

    # One record per (algorithm, channel): a library naming RSA in 223 symbols
    # is one finding with its first symbol and a count, not 223 records.
    found: dict[tuple[str, str], tuple[str, str, int]] = {}

    def emit(algorithm_name: str, operation: str, detection_method: str) -> None:
        key = (algorithm_name, detection_method.split(":", 1)[0])
        first = found.get(key)
        found[key] = (
            (operation, detection_method, 1) if first is None else (*first[:2], first[2] + 1)
        )

    def flush() -> None:
        for (algorithm_name, _channel), (operation, method, count) in found.items():
            detection_method = method if count == 1 else f"{method} (+{count - 1} more)"
            record(algorithm_name, operation, detection_method)

    def record(algorithm_name: str, operation: str, detection_method: str) -> None:
        evidence.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment_chain,
                location=location,
                algorithm=SpecificAlgorithm(name=algorithm_name),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N2_METADATA,
                confidence=score(SpecificAlgorithmTier.N2_METADATA, 0),
                operation=operation,
                detection_method=detection_method,
            )
        )

    elf_info = parse_elf(data)
    pe_info = parse_pe_imports(data)
    macho_info = MachOInfo((), ())
    if looks_like_macho(data):
        if lief_available():
            macho_info = parse_macho(data)
        else:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.MACHO_LIB_MISSING,
                    detail="lief not installed — install the 'macho' extra to analyze Mach-O",
                )
            )
    linked_libraries = (
        *elf_info.needed_libraries,
        *pe_info.linked_dlls,
        *macho_info.needed_libraries,
    )
    crypto_libraries = [
        lib
        for lib in linked_libraries
        if any(marker in lib.lower() for marker in _CRYPTO_LIBRARY_NAME_MARKERS)
    ]
    if crypto_libraries:
        coverage.append(
            CoverageRecord(CoverageFlag.LINKED_CRYPTO_LIBRARIES, detail=",".join(crypto_libraries))
        )

    # Instructions live in executable sections; the same bytes in .rsrc, an
    # Authenticode blob or appended data are coincidence. Formats whose
    # sections can't be read fall back to the whole file, still thresholded.
    code = executable_bytes(data)
    hw = detect_hardware_crypto(
        data if code is None else code, min_x86_hits=_MIN_HARDWARE_INSTRUCTION_HITS
    )
    if hw.aes_ni:
        emit("AES", "hardware-accelerated block cipher", "hardware-instruction:aes-ni")
    if hw.sha_extensions:
        emit("SHA-256", "hardware-accelerated hash", "hardware-instruction:sha-ext")
    # PCLMULQDQ is GHASH's instruction and equally CRC32/CRC64 folding's
    # (zlib, coreutils `cksum`). Only alongside AES-NI is GCM the likely reading.
    if hw.pclmulqdq and hw.aes_ni:
        emit(
            "GHASH",
            "hardware-accelerated GCM-mode authentication",
            "hardware-instruction:pclmulqdq",
        )
    if hw.arm_crypto_extension:
        emit("AES", "hardware-accelerated block cipher", "hardware-instruction:armv8-crypto")

    seen_ambiguous = False
    for hit in find_api_markers(data):
        if hit.registry_ref is not None:
            emit(hit.registry_ref, "symbol reference", f"api-symbol:{hit.marker}")
        elif hit.family is ApiFamily.BIGNUM_MODEXP and not seen_ambiguous:
            emit(_AMBIGUOUS_ASYMMETRIC_NAME, "modular exponentiation", f"api-symbol:{hit.marker}")
            seen_ambiguous = True
        elif hit.family in (
            ApiFamily.WINDOWS_CNG,
            ApiFamily.WINDOWS_CAPI,
            ApiFamily.PKCS11,
            ApiFamily.APPLE_COMMON_CRYPTO,
            ApiFamily.GENERIC_ASYMMETRIC_OPERATION,
        ):
            coverage.append(CoverageRecord(CoverageFlag.LINKED_CRYPTO_LIBRARIES, detail=hit.marker))

    # W6: CNG algorithm-identifier literals beside a CNG entry point (dossier 0013).
    for algorithm_name, identifier in find_cng_algorithms(data):
        emit(algorithm_name, "CNG algorithm provider", f"cng-literal:{identifier}")

    # W1b: the rules over the binary's own symbol tables, for algorithms the
    # exact table above did not already name. A name it attributed is never
    # counted again here — one fact read twice would pass for corroboration.
    already = {name for name, _channel in found}
    for algorithm_name, marker in attribute_symbol_table(symbol_table(data).names):
        if algorithm_name not in already:
            emit(algorithm_name, "symbol reference", f"symbol-rule:{marker}")
    flush()

    if not evidence and not crypto_libraries:
        coverage.append(CoverageRecord(CoverageFlag.NATIVE_NO_CRYPTO_RESOLVED))

    return NativeMetadataResult(evidence=tuple(evidence), coverage=tuple(coverage))
