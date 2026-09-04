"""Tests against a real .NET assembly (tests/fixtures/managed/dotnet_dll/
CryptoUsage.dll — compiled with `dotnet build -c Release`, SDK 8.0.400, from
a small C# class referencing `SHA256`, `Aes`, and `CryptoConfig`; see
`dotnet_metadata.py`'s module docstring). The parser's TypeRef/TypeDef
output was independently cross-checked against
`System.Reflection.Metadata.PEReader` (the real BCL metadata reader) reading
the same DLL — both report the identical 20 TypeRefs / 2 TypeDefs.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    SpecificAlgorithmTier,
    hypothesis_name,
)
from cbom_binary_scanner._internal.managed.dotnet_metadata import (
    MethodSignature,
    analyze_dotnet_metadata,
    parse_dotnet_metadata,
    parse_local_var_sig,
    parse_method_signature,
    read_user_string,
)

FIXTURE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoUsage.dll"
)
# Real IL fixture built for the .NET IL resolution phase (SDK 8.0.400,
# `dotnet build -c Release`), covering: a direct string literal, a
# compiler-folded `const string`, a branch-merged local, a same-assembly
# cross-method call chain, a bare-parameter passthrough, and a >3-hop
# chain — each feeding `CryptoConfig.CreateFromName`. Independently
# cross-checked against `System.Reflection.Metadata.PEReader`/
# `PEReader.GetMethodBody` reading the same DLL (a throwaway dump tool,
# not committed — same ground-truth role `javap` played for the JVM side).
CIL_FIXTURE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoIl.dll"
)


def test_real_assembly_type_references_match_bcl_ground_truth() -> None:
    # Cross-checked against `System.Reflection.Metadata.PEReader` reading
    # the same DLL: 20 TypeRefs, 2 TypeDefs, identical names/namespaces.
    metadata = parse_dotnet_metadata(FIXTURE.read_bytes())
    assert metadata is not None
    assert len(metadata.type_references) == 20
    assert len(metadata.type_definitions) == 2
    crypto_refs = {
        r.name for r in metadata.type_references if r.namespace == "System.Security.Cryptography"
    }
    assert crypto_refs == {
        "SHA256",
        "Aes",
        "ICryptoTransform",
        "HashAlgorithm",
        "SymmetricAlgorithm",
        "CryptoConfig",
    }
    type_def_names = {(d.namespace, d.name) for d in metadata.type_definitions}
    assert ("FixtureLib", "CryptoUsage") in type_def_names


def test_real_assembly_algorithm_evidence_and_name_driven_coverage() -> None:
    result = analyze_dotnet_metadata(FIXTURE.read_bytes(), "CryptoUsage.dll", ())
    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert algorithm_names == {"SHA256", "AES"}
    assert all(e.producer_tier is SpecificAlgorithmTier.DECLARATION_ONLY for e in result.evidence)
    assert all(
        e.provided_by is not None and e.provided_by.name == ".NET BCL" for e in result.evidence
    )
    flags = {c.flag for c in result.coverage}
    assert CoverageFlag.DOTNET_NAME_DRIVEN_CRYPTO in flags
    assert CoverageFlag.DOTNET_PROVIDED_CATALOG in flags


def test_infrastructure_types_are_not_reported_as_algorithms() -> None:
    result = analyze_dotnet_metadata(FIXTURE.read_bytes(), "CryptoUsage.dll", ())
    algorithm_names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert "ICryptoTransform" not in algorithm_names
    assert "HashAlgorithm" not in algorithm_names
    assert "SymmetricAlgorithm" not in algorithm_names
    assert "CryptoConfig" not in algorithm_names


def test_native_pe_yields_no_metadata() -> None:
    native_elf_bytes = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
    assert parse_dotnet_metadata(native_elf_bytes) is None


def test_non_pe_bytes_yield_no_metadata() -> None:
    assert parse_dotnet_metadata(b"not a pe file at all") is None


def test_truncated_pe_after_mz_header_yields_none_not_an_exception() -> None:
    assert parse_dotnet_metadata(b"MZ" + b"\x00" * 10) is None


def test_corrupted_cor20_metadata_rva_degrades_honestly() -> None:
    real = bytearray(FIXTURE.read_bytes())
    # Find the COR20 header via the same path parse_dotnet_metadata uses,
    # then corrupt the MetaData RVA field to point somewhere absurd.
    from cbom_binary_scanner._internal.dispatch.pe_structure import parse_pe_headers, rva_to_offset

    headers = parse_pe_headers(bytes(real))
    assert headers is not None
    clr_rva, _clr_size = headers.data_directories[14]
    cor20_offset = rva_to_offset(clr_rva, headers.sections)
    assert cor20_offset is not None
    real[cor20_offset + 8 : cor20_offset + 12] = (0xFFFFFFF0).to_bytes(4, "little")
    assert parse_dotnet_metadata(bytes(real)) is None


# --- compressed-integer / signature-blob parsing ---


def test_compressed_uint_one_byte_form() -> None:
    from cbom_binary_scanner._internal.managed.dotnet_metadata import _decode_compressed_uint

    assert _decode_compressed_uint(bytes([0x03]), 0) == (0x03, 1)


def test_compressed_uint_two_byte_form() -> None:
    from cbom_binary_scanner._internal.managed.dotnet_metadata import _decode_compressed_uint

    # 0x80 | high 6 bits, then low byte — 0x8080 -> 0x80 per ECMA-335 II.23.2 example.
    assert _decode_compressed_uint(bytes([0x80, 0x80]), 0) == (0x80, 2)


def test_compressed_uint_four_byte_form() -> None:
    from cbom_binary_scanner._internal.managed.dotnet_metadata import _decode_compressed_uint

    assert _decode_compressed_uint(bytes([0xC0, 0x00, 0x40, 0x00]), 0) == (0x4000, 4)


def test_compressed_uint_truncated_returns_none() -> None:
    from cbom_binary_scanner._internal.managed.dotnet_metadata import _decode_compressed_uint

    assert _decode_compressed_uint(bytes([0x80]), 0) is None
    assert _decode_compressed_uint(b"", 0) is None


def test_method_signature_static_two_param_returns_void() -> None:
    # calling convention 0x00 (DEFAULT, no HASTHIS), ParamCount=2, RetType=VOID.
    blob = bytes([0x00, 0x02, 0x01])
    assert parse_method_signature(blob) == MethodSignature(
        has_this=False, param_count=2, returns_void=True
    )


def test_method_signature_instance_no_params_returns_non_void() -> None:
    # HASTHIS (0x20), ParamCount=0, RetType=STRING (0x0e, anything != VOID).
    blob = bytes([0x20, 0x00, 0x0E])
    assert parse_method_signature(blob) == MethodSignature(
        has_this=True, param_count=0, returns_void=False
    )


def test_method_signature_field_sig_returns_none() -> None:
    assert parse_method_signature(bytes([0x06, 0x08])) is None  # FieldSig, not a method signature


def test_method_signature_empty_blob_returns_none() -> None:
    assert parse_method_signature(b"") is None


def test_local_var_sig_reads_count() -> None:
    assert parse_local_var_sig(bytes([0x07, 0x03, 0x08, 0x08, 0x08])) == 3


def test_local_var_sig_wrong_magic_returns_none() -> None:
    assert parse_local_var_sig(bytes([0x00, 0x03])) is None


# --- MethodDef/MemberRef table parsing, verified against real IL bytes
# independently dumped via System.Reflection.Metadata (see CIL_FIXTURE's
# comment above) ---


def _method(metadata, owner_name: str, method_name: str):  # type: ignore[no-untyped-def]
    for m in metadata.methods_by_rid.values():
        if m.owner_name == owner_name and m.name == method_name:
            return m
    raise AssertionError(f"no method {owner_name}.{method_name} found")


def test_direct_literal_method_il_matches_ground_truth() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    method = _method(metadata, "DirectLiteral", "UseCipher")
    assert method.il == bytes.fromhex("7201000070280E00000A262A")
    assert method.signature == MethodSignature(has_this=True, param_count=0, returns_void=True)
    assert method.local_count == 0


def test_branch_merged_method_has_one_local_from_standalone_sig() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    method = _method(metadata, "BranchMerged", "UseCipher")
    assert method.il == bytes.fromhex("032C0872010000700A2B0672110000700A06280E00000A262A")
    assert method.local_count == 1
    assert method.signature == MethodSignature(has_this=True, param_count=1, returns_void=True)


def test_cross_method_chain_call_tokens_target_methoddef_rows() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    use_cipher = _method(metadata, "CrossMethodChain", "UseCipher")
    get_algorithm_name = _method(metadata, "CrossMethodChain", "GetAlgorithmName")
    pick_name = _method(metadata, "CrossMethodChain", "PickName")
    assert use_cipher.il == bytes.fromhex("022808000006280E00000A262A")
    assert get_algorithm_name.il == bytes.fromhex("0228070000062A")
    assert pick_name.il == bytes.fromhex("72250000702A")


def test_parameter_passthrough_reads_the_declared_parameter_slot() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    method = _method(metadata, "ParameterPassthrough", "UseCipher")
    assert method.il == bytes.fromhex("03280E00000A262A")
    assert method.signature == MethodSignature(has_this=True, param_count=1, returns_void=True)


def test_too_deep_chain_bodies_are_all_captured_for_the_resolver_to_bound() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    for name in ("Hop1", "Hop2", "Hop3", "Hop4", "UseCipher"):
        method = _method(metadata, "TooDeepChain", name)
        assert method.il is not None


def test_memberref_create_from_name_resolved_with_owner_and_signature() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    matches = [
        m
        for m in metadata.member_refs_by_rid.values()
        if m.owner_name == "CryptoConfig" and m.name == "CreateFromName"
    ]
    assert len(matches) == 1
    member_ref = matches[0]
    assert member_ref.signature is not None
    assert member_ref.signature.has_this is False  # CreateFromName is a static factory
    assert member_ref.signature.param_count == 1


def test_read_user_string_matches_real_ldstr_token_ground_truth() -> None:
    # DirectLiteral.UseCipher's IL (see test above) is `ldstr 0x70000001`
    # -> US heap index 1 -> "AES" (independently confirmed via
    # PEReader.GetMethodBody + a manual hex read against this same DLL).
    data = CIL_FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    assert read_user_string(data, metadata.user_strings_offset, 1) == "AES"
    # BranchMerged.UseCipher's else-branch is `ldstr 0x70000011` -> index 0x11.
    assert read_user_string(data, metadata.user_strings_offset, 0x11) == "TripleDES"


def test_read_user_string_index_zero_is_empty() -> None:
    data = CIL_FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    assert read_user_string(data, metadata.user_strings_offset, 0) == ""


def test_read_user_string_no_stream_returns_empty() -> None:
    assert read_user_string(b"whatever", None, 5) == ""


def test_abstract_method_has_rva_zero_and_no_il_body() -> None:
    # AbstractCipher.UseCipher is a real `abstract` method — RVA 0, no
    # managed body — confirmed via the same ground-truth dump tool
    # (`rva=0`). The parser must record its signature (still resolvable
    # as a call target's shape) without inventing IL bytes for it.
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    method = _method(metadata, "AbstractCipher", "UseCipher")
    assert method.il is None
    assert method.local_count == 0
    assert method.signature == MethodSignature(has_this=True, param_count=0, returns_void=True)


def test_every_other_method_in_the_fixture_has_a_real_body() -> None:
    metadata = parse_dotnet_metadata(CIL_FIXTURE.read_bytes())
    assert metadata is not None
    bodyless = [
        m
        for m in metadata.methods_by_rid.values()
        if m.il is None and not (m.owner_name == "AbstractCipher" and m.name == "UseCipher")
    ]
    assert bodyless == []
