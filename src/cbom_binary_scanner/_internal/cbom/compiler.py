"""Build a `CbomDocument` from a `ScanResult`.

The only place that resolves asset occurrences back to their `EvidenceRecord`s,
and the only caller of the PQC classifier.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import PurePath

from cbom_binary_scanner._internal.cbom import parameters as call_parameters
from cbom_binary_scanner._internal.cbom.ir import (
    CbomComponent,
    CbomCoverage,
    CbomDocument,
    CbomOccurrence,
)
from cbom_binary_scanner._internal.cbom.pqc_classifier import classify
from cbom_binary_scanner._internal.confidence import (
    count_lanes,
    downgrade,
    escalate,
    score,
    usage_confidence,
)
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    CONFIDENCE_ORDER,
    COVERAGE_GAPS,
    AlgorithmFamily,
    CertificateMaterial,
    Confidence,
    EvidenceRecord,
    EvidenceType,
    FamilyOnlyTier,
    Hypothesis,
    InvokedStatus,
    MaterialTier,
    ProtocolConfig,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    hypothesis_name,
)
from cbom_binary_scanner._internal.result import ScanResult, library_dict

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
    usage, usage_basis = usage_of(record)
    return CbomOccurrence(
        location=location,
        line=record.location.line,
        offset=record.location.offset,
        symbol=record.location.function,
        section=record.location.section,
        member=record.location.file,
        evidence_type=record.evidence_type.value,
        producer_module=record.producer_module,
        address=record.location.address,
        tier=record.producer_tier.value,
        method=record.detection_method,
        # One occurrence is one lane; the component combines its lanes.
        confidence=usage_confidence(usage, 1).value,
        usage=usage,
        usage_basis=usage_basis,
        referenced_by=record.location.referenced_by,
    )


# What an occurrence says about whether the code is *used*, strongest first.
# Only what the evidence itself shows: "linked" means the code or the name of
# an API is in the binary and no call path was analysed -- it is not a claim
# that nothing calls it. "library-internal" is a call made inside a crypto
# library's own code rather than by the application.
USAGE_ORDER: tuple[str, ...] = (
    "observed",
    "called",
    "referenced",
    "linked",
    "instruction",
    "library-internal",
    "runtime-provided",
    "present",
    "declared",
    "configured",
)

# Detection-method prefixes (the part before the first ':') that read a
# setting or a dependency declaration rather than code.
_CONFIGURED_METHODS = frozenset({"go-godebug", "ciphersuite", "artifact_config"})
_DECLARED_METHODS = frozenset({"go-buildinfo", "composition"})


def usage_of(record: EvidenceRecord) -> tuple[str, str]:
    """`(usage, basis)` for one record: its `USAGE_ORDER` value and a sentence on why."""
    method = record.detection_method or ""
    channel = method.split(":", 1)[0]
    tier = record.producer_tier
    if (
        record.evidence_type is EvidenceType.RUNTIME_OBSERVED
        or record.invoked is InvokedStatus.OBSERVED
    ):
        return "observed", f"seen executing at runtime ({method or tier.value})"
    if record.provider_internal:
        return (
            "library-internal",
            "the call is inside the crypto library's own code, not the application's",
        )
    if record.provided_by is not None and record.provided_by.scope == "runtime":
        return (
            "runtime-provided",
            f"provided by the bundled runtime ({record.provided_by.name}); not evidence the "
            "application uses it",
        )
    if tier is SpecificAlgorithmTier.CALL_SITE:
        return "called", "a call to this API appears in the code"
    if channel in _CONFIGURED_METHODS or tier is MaterialTier.M4_MATERIAL:
        return "configured", f"read from configuration or key material ({method or tier.value})"
    if channel in _DECLARED_METHODS or tier is SpecificAlgorithmTier.LIBRARY_DECLARED:
        return (
            "declared",
            "a bundled library or module dependency provides it; no code evidence of use",
        )
    if tier in (
        SpecificAlgorithmTier.DECLARATION_ONLY,
        SpecificAlgorithmTier.DECLARATION_TEXTUAL_REFERENCE,
    ):
        return "declared", "the type is referenced in metadata; no call to it was found"
    if tier is FamilyOnlyTier.REFLECTION_UNVERIFIED:
        return "declared", "a reflective class load whose target could not be resolved"
    if record.location.referenced_by:
        users = ", ".join(record.location.referenced_by[:3])
        more = len(record.location.referenced_by) - 3
        return "referenced", f"code references it: {users}" + (
            f" (+{more} more)" if more > 0 else ""
        )
    if channel.startswith("go-"):
        return (
            "linked",
            "the Go linker kept this package's functions; "
            "call path from the application not analysed",
        )
    if channel in ("api-symbol", "symbol-rule", "cng-literal"):
        return (
            "linked",
            "the binary names this crypto API (import, export or symbol); call sites not analysed",
        )
    if channel == "hardware-instruction":
        return (
            "instruction",
            "CPU crypto instructions are present in executable code; call path not analysed",
        )
    if tier is SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS:
        return (
            "instruction",
            "the algorithm's constants are instruction operands in this function; "
            "call path not analysed",
        )
    return (
        "present",
        "the algorithm's code or data is in the file; no code reference to it was resolved",
    )


def _strongest_usage(occurrences: tuple[CbomOccurrence, ...]) -> tuple[str | None, str | None]:
    ranked = [o for o in occurrences if o.usage is not None]
    if not ranked:
        return None, None
    best = min(ranked, key=lambda o: USAGE_ORDER.index(o.usage or ""))
    return best.usage, best.usage_basis


def _usage_confidence(asset: CryptographicAsset, usage: str | None) -> tuple[Confidence, str]:
    """The component's confidence and a sentence on why (`confidence.usage_confidence`).

    Usage sets the start and the ceiling; each further independent lane raises
    it toward the ceiling. A correlator contradiction (a disabled algorithm, a
    library version that cannot hold it) then lowers it one step."""
    usage = usage or "present"
    distinct = set(asset.producer_tiers)
    lanes = count_lanes(distinct)
    confidence = usage_confidence(usage, lanes)
    tiers = ", ".join(sorted(t.value for t in distinct))
    basis = (
        f"usage={usage}, {lanes} independent lane{'s' if lanes > 1 else ''} "
        f"({tiers}) -> {confidence.value}"
    )
    # Did a correlator rule lower the asset below what its tiers give? The same
    # arithmetic as `correlator.collapse.confidence_from_tiers`, called through
    # `confidence.py` directly: importing the correlator would cycle.
    from_tiers = Confidence.NONE
    for tier in distinct:
        from_tiers = escalate(from_tiers, score(tier, len(distinct) - 1))
    if CONFIDENCE_ORDER.index(asset.confidence) < CONFIDENCE_ORDER.index(from_tiers):
        confidence = downgrade(confidence)
        basis += f"; lowered to {confidence.value} by a contradiction rule in this scan"
    return confidence, basis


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
    "pkcs1v15": "pkcs1v15",  # the call-site spelling (Go, C, JVM rules)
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
    """True if `name` can take a `-<bits>` suffix (not `SHA-256`, `PBKDF2WithHmacSHA256`)."""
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
        certificate_purpose=hypothesis.purpose,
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

    built = []
    for asset in result.assets:
        source_records = [evidence_by_id[eid] for eid in asset.occurrences if eid in evidence_by_id]
        built.append((asset, _build_component(asset, source_records)))

    # Call sites from the optional Ghidra pass, each to its one best component.
    sites_of, unmatched_sites = call_parameters.assign(
        call_parameters.call_sites(result.parameters), [c.name for _, c in built]
    )
    # A component whose call sites state several exact key sizes becomes one per size
    # (`rsa` -> `rsa-2048`, `rsa-3072`), each with its own calls; sites of no one size keep
    # the unsized component and its bom-ref.
    pieces: list[tuple[CryptographicAsset, CbomComponent, list[call_parameters.CallSite]]] = []
    split_refs: dict[str, tuple[str, ...]] = {}
    for index, (asset, component) in enumerate(built):
        sites_here = sites_of.get(index, [])
        groups = (
            call_parameters.split_by_key_size(sites_here, component.primitive)
            if component.asset_type == "algorithm" and component.parameter_set_identifier is None
            else [(None, sites_here)]
        )
        if len(groups) == 1:
            pieces.append((asset, component, sites_here))
            continue
        refs = []
        for bits, group in groups:
            piece = component
            if bits is not None:
                piece = replace(
                    component,
                    bom_ref=f"{component.bom_ref}-{bits}",
                    name=f"{component.name}-{bits}"
                    if bits.isdigit() and _is_sizeable(component.name, int(bits))
                    else component.name,
                    parameter_set_identifier=bits,
                )
            refs.append(piece.bom_ref)
            pieces.append((asset, piece, group))
        split_refs[component.bom_ref] = tuple(refs)

    for asset, component, sites in pieces:
        usage, usage_basis = _strongest_usage(component.occurrences)
        ghidra_call = call_parameters.called_from(sites)
        if ghidra_call is not None and USAGE_ORDER.index("called") < USAGE_ORDER.index(
            usage or "present"
        ):
            usage, usage_basis = "called", ghidra_call
        settled = call_parameters.promoted(sites, component.primitive)
        confidence, confidence_basis = _usage_confidence(asset, usage)
        components.append(
            replace(
                component,
                confidence=confidence.value,
                usage=usage,
                usage_basis=usage_basis,
                confidence_basis=confidence_basis,
                call_sites=tuple(sites),
                parameter_summary=call_parameters.summary(sites),
                reached=call_parameters.reached(sites),
                parameter_set_identifier=component.parameter_set_identifier
                or settled.get("key_size"),
                padding=component.padding or _cyclonedx_padding(settled.get("padding")),
                curve=component.curve or settled.get("curve"),
                # A call site's mode in the CycloneDX enum, as evidence modes are (line ~318).
                mode=component.mode or _cyclonedx_mode(settled.get("mode")),
            )
        )
    if split_refs:  # a reference to a split component points at every piece of it
        components = [
            replace(
                c,
                composite_with_refs=tuple(
                    r for ref in c.composite_with_refs for r in split_refs.get(ref, (ref,))
                ),
            )
            for c in components
        ]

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
        libraries=tuple(library_dict(fp) for fp in result.libraries),
        parameter_runs=tuple(
            {k: v for k, v in r.to_dict().items() if k not in ("findings", "unclassified_calls")}
            for r in result.parameters
        ),
        unmatched_call_sites=tuple(unmatched_sites),
        unclassified_crypto_calls=tuple(
            {
                "file": r.file,
                "api": u.symbol,
                "caller": u.caller,
                "address": u.address,
                "raw": u.raw,
            }
            for r in result.parameters
            for u in r.unclassified
        ),
    )
