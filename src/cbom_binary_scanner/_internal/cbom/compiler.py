"""`ScanResult` -> `CbomDocument` — the one place that reads back through
`CryptographicAsset.occurrences` to the underlying `EvidenceRecord`s
(`CryptographicAsset` itself carries no `Location`/`CryptoParameters` —
only evidence IDs), and the one place that calls the PQC classifier.
"""

from __future__ import annotations

from pathlib import PurePath

from cbom_binary_scanner._internal.cbom.ir import (
    CbomComponent,
    CbomCoverage,
    CbomDocument,
    CbomOccurrence,
)
from cbom_binary_scanner._internal.cbom.pqc_classifier import classify
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    COVERAGE_GAPS,
    AlgorithmFamily,
    CertificateMaterial,
    EvidenceRecord,
    Hypothesis,
    ProtocolConfig,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
    hypothesis_name,
)
from cbom_binary_scanner._internal.result import ScanResult

# `EvidenceRecord.operation` -> CycloneDX `cryptoFunctions` enum values this
# operation unambiguously implies. Deliberately omits any operation whose
# direction/purpose isn't knowable from a factory call alone (a `Cipher`
# factory call doesn't say encrypt vs. decrypt; a `Signature` factory call
# doesn't say sign vs. verify) — never guessing one direction over the
# other, the same discipline as the rest of this table.
_OPERATION_CRYPTO_FUNCTIONS: dict[str, tuple[str, ...]] = {
    "message_digest": ("digest",),
    "hash_algorithm": ("digest",),
    "mac": ("tag",),
    "keyed_hash_algorithm": ("tag",),
    "key_generation": ("keygen",),
    "keypair_generation": ("keygen",),
    "cng_algorithm": ("keygen",),
    "secret_key_factory": ("keyderive",),
}


def _bom_ref(asset_id: str) -> str:
    return f"crypto-asset-{asset_id}"


def _to_occurrence(record: EvidenceRecord) -> CbomOccurrence:
    chain = record.containment_chain
    location = chain[0] if chain else record.artifact_path
    for part in chain[1:]:
        location += f"!/{part}"
    # Phase L1's placement, rendered into `location` because CycloneDX has no
    # field for an archive member or a section.
    #
    # The member is appended only when it adds something. `location.file` is
    # also used by the managed-code producers for the declaring class, which
    # the containment chain already carries in a slightly different spelling
    # (`com/example/Foo` against `com/example/Foo.class`), so appending it
    # unconditionally duplicated the path -- a regression the first attempt
    # shipped and a test caught. A chain tail that already starts with the
    # file name means the chain has said it.
    tail = chain[-1] if chain else ""
    member = record.location.file
    if member and not tail.startswith(member):
        location += f"!/{member}"
    if record.location.section:
        location += f"!{record.location.section}"
    return CbomOccurrence(
        location=location,
        line=record.location.line,
        offset=record.location.offset,
        symbol=record.location.function,
        section=record.location.section,
        member=record.location.file,
        evidence_type=record.evidence_type.value,
        producer_module=record.producer_module,
    )


def _first_set(records: list[EvidenceRecord], attr: str) -> str | None:
    for record in records:
        value = getattr(record.parameters, attr)
        if value:
            return str(value)
    return None


# CycloneDX 1.6/1.7 `algorithmProperties.mode` and `.padding` are closed
# enums (tests/fixtures/cyclonedx/bom-1.{6,7}.schema.json). Evidence keeps the
# spelling the source used — JCA `"GCM"`/`"NoPadding"`, .NET `CipherMode.CBC`
# /`PaddingMode.None` — and this is the one place it becomes a schema value.
# A recognized mode or padding the enum has no slot for is `other`, never
# dropped and never forced into the nearest-looking slot.
_CDX_MODES = frozenset({"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"})
_MODE_ALIASES = {"sic": "ctr"}  # BouncyCastle's name for CTR
_CDX_PADDINGS: dict[str, str] = {
    "nopadding": "raw",
    "none": "raw",  # .NET PaddingMode.None
    "pkcs5padding": "pkcs5",
    "pkcs5": "pkcs5",
    "pkcs7padding": "pkcs7",
    "pkcs7": "pkcs7",
    "pkcs1padding": "pkcs1v15",
    "pkcs1": "pkcs1v15",
    "oaeppadding": "oaep",
    "oaep": "oaep",
}


def _cyclonedx_mode(value: str | None) -> str | None:
    if value is None:
        return None
    key = value.strip().lower()
    key = _MODE_ALIASES.get(key, key)
    if key in _CDX_MODES:
        return key
    # CFB8/CFB128 and OFB64 are the CFB/OFB modes at a stated segment size.
    base = key.rstrip("0123456789")
    return base if base in ("cfb", "ofb") else "other"


def _cyclonedx_padding(value: str | None) -> str | None:
    if value is None:
        return None
    key = value.strip().lower()
    if key.startswith("oaepwith"):  # OAEPWithSHA-256AndMGF1Padding and kin
        return "oaep"
    return _CDX_PADDINGS.get(key, "other")


def _crypto_functions(records: list[EvidenceRecord]) -> tuple[str, ...]:
    functions: list[str] = []
    for record in records:
        if record.operation is None:
            continue
        for fn in _OPERATION_CRYPTO_FUNCTIONS.get(record.operation, ()):
            if fn not in functions:
                functions.append(fn)
    return tuple(functions)


def _is_sizeable(name: str, key_size: int | None) -> bool:
    """Whether `name` takes a `-<bits>` suffix: only a bare algorithm word does, never
    a name that already carries its parameters (`SHA-256`, `PBKDF2WithHmacSHA256`)."""
    return key_size is not None and name.isalpha()


def _build_algorithm_component(
    asset: CryptographicAsset,
    hypothesis: AlgorithmFamily | SpecificAlgorithm,
    source_records: list[EvidenceRecord],
) -> CbomComponent:
    classification = classify(hypothesis_name(hypothesis))
    # Unioned across occurrences: one S-box collapsed from several hits is one
    # component, and every function that reaches it is part of the answer.
    referenced_by = sorted({name for r in source_records for name in r.location.referenced_by})
    name = hypothesis_name(hypothesis)
    return CbomComponent(
        bom_ref=_bom_ref(asset.asset_id),
        # A plain-letter name with a stated key size reads `RSA-1024` / `AES-256`, the
        # CycloneDX convention; the same size is also in parameterSetIdentifier.
        name=f"{name}-{asset.key_size}" if _is_sizeable(name, asset.key_size) else name,
        asset_type="algorithm",
        primitive=classification.primitive,
        parameter_set_identifier=None if asset.key_size is None else str(asset.key_size),
        algorithm_family=classification.algorithm_family,
        curve=_first_set(source_records, "curve"),
        mode=_cyclonedx_mode(_first_set(source_records, "mode")),
        padding=_cyclonedx_padding(_first_set(source_records, "padding")),
        crypto_functions=_crypto_functions(source_records),
        classical_security_level=classification.classical_security_level,
        nist_quantum_security_level=classification.nist_quantum_security_level,
        oid=classification.oid,
        confidence=asset.confidence.value,
        occurrences=tuple(_to_occurrence(r) for r in source_records),
        migration_replacement=classification.migration_replacement,
        harvest_now_decrypt_later=classification.harvest_now_decrypt_later,
        composite_with_refs=tuple(_bom_ref(cw) for cw in asset.composite_with),
        referenced_by=tuple(referenced_by),
    )


def _build_certificate_component(
    asset: CryptographicAsset,
    hypothesis: CertificateMaterial,
    source_records: list[EvidenceRecord],
) -> CbomComponent:
    return CbomComponent(
        bom_ref=_bom_ref(asset.asset_id),
        name=hypothesis.subject_name,
        asset_type="certificate",
        primitive=None,
        parameter_set_identifier=None,
        algorithm_family=None,
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=None,
        oid=None,
        confidence=asset.confidence.value,
        occurrences=tuple(_to_occurrence(r) for r in source_records),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        composite_with_refs=tuple(_bom_ref(cw) for cw in asset.composite_with),
        certificate_subject_name=hypothesis.subject_name,
        certificate_issuer_name=hypothesis.issuer_name,
        certificate_serial_number=hypothesis.serial_number,
        certificate_not_valid_before=hypothesis.not_valid_before,
        certificate_not_valid_after=hypothesis.not_valid_after,
        certificate_signature_algorithm=hypothesis.signature_algorithm,
        certificate_key_algorithm=hypothesis.key_algorithm,
        certificate_key_size_bits=hypothesis.key_size_bits,
        certificate_self_signed=hypothesis.self_signed,
    )


def _build_related_material_component(
    asset: CryptographicAsset,
    hypothesis: RelatedCryptoMaterial,
    source_records: list[EvidenceRecord],
) -> CbomComponent:
    return CbomComponent(
        bom_ref=_bom_ref(asset.asset_id),
        name=hypothesis.material_type,
        asset_type="related-crypto-material",
        primitive=None,
        parameter_set_identifier=None,
        algorithm_family=None,
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=None,
        oid=None,
        confidence=asset.confidence.value,
        occurrences=tuple(_to_occurrence(r) for r in source_records),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        composite_with_refs=tuple(_bom_ref(cw) for cw in asset.composite_with),
        related_material_type=hypothesis.material_type,
        related_material_size_bits=hypothesis.size_bits,
        related_material_format=hypothesis.format,
    )


def _build_protocol_component(
    asset: CryptographicAsset,
    hypothesis: ProtocolConfig,
    source_records: list[EvidenceRecord],
) -> CbomComponent:
    return CbomComponent(
        bom_ref=_bom_ref(asset.asset_id),
        # The component keeps the bare protocol name; `hypothesis_name`'s
        # richer form exists to separate assets, not to rename them in output.
        name=hypothesis.protocol_type,
        asset_type="protocol",
        primitive=None,
        parameter_set_identifier=None,
        algorithm_family=None,
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=None,
        oid=None,
        confidence=asset.confidence.value,
        occurrences=tuple(_to_occurrence(r) for r in source_records),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        composite_with_refs=tuple(_bom_ref(cw) for cw in asset.composite_with),
        protocol_type=hypothesis.protocol_type,
        protocol_version=hypothesis.version,
        protocol_cipher_suites=hypothesis.cipher_suites,
        protocol_disabled_features=hypothesis.disabled_features,
        protocol_weaknesses=hypothesis.weaknesses,
    )


def _build_component(
    asset: CryptographicAsset, source_records: list[EvidenceRecord]
) -> CbomComponent:
    hypothesis: Hypothesis = asset.hypothesis
    if isinstance(hypothesis, (AlgorithmFamily, SpecificAlgorithm)):
        return _build_algorithm_component(asset, hypothesis, source_records)
    if isinstance(hypothesis, CertificateMaterial):
        return _build_certificate_component(asset, hypothesis, source_records)
    if isinstance(hypothesis, RelatedCryptoMaterial):
        return _build_related_material_component(asset, hypothesis, source_records)
    return _build_protocol_component(asset, hypothesis, source_records)


def build_cbom_ir(result: ScanResult) -> CbomDocument:
    evidence_by_id = {e.evidence_id: e for e in result.evidence}
    components: list[CbomComponent] = []

    for asset in result.assets:
        source_records = [evidence_by_id[eid] for eid in asset.occurrences if eid in evidence_by_id]
        components.append(_build_component(asset, source_records))

    # The same flag on the same file repeats once per producer that saw it;
    # the CBOM states each fact once, in first-seen order.
    coverage: list[CbomCoverage] = []
    seen: set[tuple[str, str | None]] = set()
    for record in result.coverage:
        key = (record.flag.value, record.detail)
        if key not in seen:
            seen.add(key)
            coverage.append(CbomCoverage(*key, gap=record.flag in COVERAGE_GAPS))

    return CbomDocument(
        components=tuple(components),
        # The file name only: the CBOM is shared, the scanning host's paths aren't.
        subject_name=PurePath(result.artifact_path).name or None,
        coverage=tuple(coverage),
        aggregate="incomplete" if any(c.gap for c in coverage) else "unknown",
    )
