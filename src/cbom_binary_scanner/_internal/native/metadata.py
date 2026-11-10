"""N2 orchestrator: image model, hardware and API-marker signals -> evidence and coverage records.

Every result is flagged presence-only (`NATIVE_PRESENCE` +
`NATIVE_USAGE_NOT_ANALYZED`): this lens sees libraries, imports and
instruction bytes, not execution.

`N2_METADATA` is a specific-algorithm tier, so each record names one algorithm:
- Hardware instructions: e.g. AES-NI -> AES.
- API markers unique to one profile: that profile's `registry_ref`.
- Ambiguous markers (e.g. `BIGNUM_MODEXP`): named as such, e.g.
  "asymmetric (unspecified — modexp API only)", never guessed.
"""

from __future__ import annotations

import re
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
from cbom_binary_scanner._internal.native.ar_archive import archive_members, is_archive
from cbom_binary_scanner._internal.native.binary_image import BinaryImage, read_image
from cbom_binary_scanner._internal.native.cng_literals import find_cng_algorithms
from cbom_binary_scanner._internal.native.hardware import (
    HardwareCryptoHint,
    densest_instruction_offset,
    detect_hardware_crypto,
)
from cbom_binary_scanner._internal.native.macho import (
    MachOInfo,
    lief_available,
    looks_like_macho,
    parse_macho,
)
from cbom_binary_scanner._internal.native.placement import all_sections, executable_bytes
from cbom_binary_scanner._internal.native.symbol_rules import attribute_symbol_table
from cbom_binary_scanner._internal.native.symbol_table import symbol_table

_ALNUM = re.compile(rb"[A-Za-z0-9]")
_WORD_RUN = re.compile(rb"[A-Za-z0-9_]+")
# A name the index answers: letters, digits and inner underscores, alphanumeric at both ends.
_INDEXABLE = re.compile(rb"[A-Za-z0-9](?:[A-Za-z0-9_]*[A-Za-z0-9])?")

# The index of the last binary asked about: `name_offset` is called once per marker and
# symbol (thousands per library), all on the same `data`.
_name_index_cache: tuple[bytes, dict[bytes, int]] | None = None


def _name_index(data: bytes) -> dict[bytes, int]:
    """First valid offset of every name `_INDEXABLE` describes.

    Such a name occurs validly (no letter or digit on either side) exactly where it spans
    whole `_`-separated pieces of a `[A-Za-z0-9_]` run: `x_EVP_md5_y` holds `EVP_md5`, `md5`,
    `x_EVP` and the rest, never `VP_md5`. So one pass over the runs indexes every valid
    occurrence of every such name."""
    global _name_index_cache
    if _name_index_cache is None or _name_index_cache[0] is not data:
        index: dict[bytes, int] = {}
        for m in _WORD_RUN.finditer(data):
            run, base = m.group(), m.start()
            if b"_" not in run:
                index.setdefault(run, base)
                continue
            starts, ends, at = [], [], 0
            for piece in run.split(b"_"):
                if piece:
                    starts.append(at)
                    ends.append(at + len(piece))
                at += len(piece) + 1
            for s in starts:
                for e in ends:
                    if e > s:
                        index.setdefault(run[s:e], base + s)
        _name_index_cache = (data, index)
    return _name_index_cache[1]


# Hardware crypto instructions (AES-NI, SHA, PCLMULQDQ, ARMv8 AES) are OFF in the pipeline
# (user decision, 2026-11-10). Their presence is not use of the cipher: Go's runtime hashes maps
# with AES instructions, so every Go binary reported "AES" (43 / 43 Go programs with no AES,
# x86-64 and arm64). Back on only with function-level attribution (a cluster inside
# `runtime.aeshash`, Rust aHash ... is not a cipher), developed and measured on held-out sets
# first. `native/hardware.py` and its unit tests stay.
HARDWARE_INSTRUCTIONS_ENABLED = False


def name_offset(data: bytes, name: str) -> int | None:
    """Offset of the first whole-name occurrence of `name` in `data`.

    Not bordered by letters or digits (`aes_encrypt` is not in `vpaes_encrypt`);
    underscores are allowed, as in `api_markers`. This is where the name is
    stored (import/string table or literal), not a call site.
    """
    needle = name.encode("ascii", "ignore")
    if not needle:
        return 0
    # A full scan per name cost ~7 ms on a 10 MB library, thousands of times over for the
    # libraries a PyInstaller bundle carries (dossier 0024); a plain name is looked up in an
    # index built once per binary instead.
    if _INDEXABLE.fullmatch(needle):
        valid = _name_index(data).get(needle)
        if valid is not None:
            return valid
        first = data.find(needle)  # no valid occurrence: the first of any (below)
        return None if first < 0 else first
    end = len(data)
    first = data.find(needle)
    if first < 0:
        return None
    # The same rule as `re.search(rb"(?<![A-Za-z0-9])" + name + rb"(?![A-Za-z0-9])")`, by
    # `bytes.find`: a lookbehind regex scans a 10 MB library byte by byte for every marker.
    index = first
    while index >= 0:
        before = data[index - 1 : index] if index else b""
        after = data[index + len(needle) : index + len(needle) + 1]
        if not _ALNUM.match(before) and not _ALNUM.match(after):
            return index
        index = data.find(needle, index + 1, end)
    # A C++ name is length-prefixed inside its mangling (`3AES`), which the
    # boundary rule above refuses; any occurrence is then the best there is.
    return first


def cng_literal_offset(data: bytes, identifier: str) -> int | None:
    """Start of a CNG algorithm identifier's UTF-16 literal, matched as in `cng_literals`."""
    index = data.find(b"\x00\x00" + identifier.encode("utf-16-le") + b"\x00\x00")
    return None if index < 0 else index + 2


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


def _fallback_detail(data: bytes, image: BinaryImage | None) -> str | None:
    """Which images (or archive members) the primary reader failed on, and why."""
    if image is not None:
        return image.fallback_reason
    if not is_archive(data):
        return None
    reasons = [
        member_image.fallback_reason
        for member in archive_members(data)
        if not member.is_special
        and (member_image := read_image(data, member.start, member.size)) is not None
        and member_image.fallback_reason
    ]
    if not reasons:
        return None
    return f"{len(reasons)} archive member(s) read by the fallback reader; first: {reasons[0]}"


def analyze_native_metadata(
    data: bytes, artifact_path: str, containment_chain: tuple[str, ...]
) -> NativeMetadataResult:
    id_counter = [0]
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = [
        CoverageRecord(CoverageFlag.NATIVE_PRESENCE),
        CoverageRecord(CoverageFlag.NATIVE_USAGE_NOT_ANALYZED),
    ]

    # One record per (algorithm, channel): a library naming RSA in 223 symbols
    # is one finding with its first symbol and a count, not 223 records.
    # The offset is the first hit's -- where that name or instruction sits in
    # the file -- and the pipeline places it (section, address, function).
    found: dict[tuple[str, str], tuple[str, str, int, int | None]] = {}

    def emit(
        algorithm_name: str, operation: str, detection_method: str, offset: int | None
    ) -> None:
        key = (algorithm_name, detection_method.split(":", 1)[0])
        first = found.get(key)
        found[key] = (
            (operation, detection_method, 1, offset)
            if first is None
            else (first[0], first[1], first[2] + 1, first[3])
        )

    def flush() -> None:
        for (algorithm_name, _channel), (operation, method, count, offset) in found.items():
            detection_method = method if count == 1 else f"{method} (+{count - 1} more)"
            record(algorithm_name, operation, detection_method, offset)

    def record(
        algorithm_name: str, operation: str, detection_method: str, offset: int | None
    ) -> None:
        evidence.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment_chain,
                location=Location(offset=offset),
                algorithm=SpecificAlgorithm(name=algorithm_name),
                evidence_type=EvidenceType.STATIC,
                producer_module="M3",
                producer_tier=SpecificAlgorithmTier.N2_METADATA,
                confidence=score(SpecificAlgorithmTier.N2_METADATA, 0),
                operation=operation,
                detection_method=detection_method,
            )
        )

    image = read_image(data)
    fallback = _fallback_detail(data, image)
    if fallback:
        coverage.append(CoverageRecord(CoverageFlag.NATIVE_READER_FALLBACK, detail=fallback))
    macho_info = MachOInfo((), ())
    if looks_like_macho(data):
        if lief_available():
            macho_info = parse_macho(data)
        else:
            coverage.append(
                CoverageRecord(
                    CoverageFlag.MACHO_LIB_MISSING,
                    detail="lief not installed — a required dependency; reinstall the package",
                )
            )
    linked_libraries = (
        *(() if image is None else image.needed_libraries),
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
    code_regions = [
        (s.file_offset, data[s.file_offset : s.file_offset + s.size])
        for s in all_sections(data)
        if s.executable and s.occupies_file
    ] or [(0, data)]
    hw = (
        detect_hardware_crypto(
            data if code is None else code, min_x86_hits=_MIN_HARDWARE_INSTRUCTION_HITS
        )
        if HARDWARE_INSTRUCTIONS_ENABLED
        else HardwareCryptoHint()
    )
    if hw.aes_ni:
        emit(
            "AES",
            "hardware-accelerated block cipher",
            "hardware-instruction:aes-ni",
            densest_instruction_offset(code_regions, "aes-ni"),
        )
    if hw.sha_extensions:
        emit(
            "SHA-256",
            "hardware-accelerated hash",
            "hardware-instruction:sha-ext",
            densest_instruction_offset(code_regions, "sha-ext"),
        )
    # PCLMULQDQ is GHASH's instruction and equally CRC32/CRC64 folding's
    # (zlib, coreutils `cksum`). Only alongside AES-NI is GCM the likely reading.
    if hw.pclmulqdq and hw.aes_ni:
        emit(
            "GHASH",
            "hardware-accelerated GCM-mode authentication",
            "hardware-instruction:pclmulqdq",
            densest_instruction_offset(code_regions, "pclmulqdq"),
        )
    if hw.arm_crypto_extension:
        emit(
            "AES",
            "hardware-accelerated block cipher",
            "hardware-instruction:armv8-crypto",
            densest_instruction_offset(code_regions, "armv8-crypto"),
        )

    seen_ambiguous = False
    for hit in find_api_markers(data):
        if hit.registry_ref is not None:
            emit(
                hit.registry_ref,
                "symbol reference",
                f"api-symbol:{hit.marker}",
                name_offset(data, hit.marker),
            )
        elif hit.family is ApiFamily.BIGNUM_MODEXP and not seen_ambiguous:
            emit(
                _AMBIGUOUS_ASYMMETRIC_NAME,
                "modular exponentiation",
                f"api-symbol:{hit.marker}",
                name_offset(data, hit.marker),
            )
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
        emit(
            algorithm_name,
            "CNG algorithm provider",
            f"cng-literal:{identifier}",
            cng_literal_offset(data, identifier),
        )

    # W1b: the rules over the binary's own symbol tables, for algorithms the
    # exact table above did not already name. A name it attributed is never
    # counted again here — one fact read twice would pass for corroboration.
    already = {name for name, _channel in found}
    for algorithm_name, marker in attribute_symbol_table(symbol_table(data).names):
        if algorithm_name not in already:
            emit(
                algorithm_name,
                "symbol reference",
                f"symbol-rule:{marker}",
                name_offset(data, marker),
            )
    flush()

    if not evidence and not crypto_libraries:
        coverage.append(CoverageRecord(CoverageFlag.NATIVE_NO_CRYPTO_RESOLVED))

    return NativeMetadataResult(evidence=tuple(evidence), coverage=tuple(coverage))
