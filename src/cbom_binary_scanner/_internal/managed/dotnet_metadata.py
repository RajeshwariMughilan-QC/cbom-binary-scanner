"""Phase 5 Step 5 — .NET (ECMA-335) metadata: TypeRef/TypeDef scanning.

Parses just enough of a managed PE's `#~`/`#-` metadata tables stream
(ECMA-335 II.22/II.24) to read the `TypeRef` and `TypeDef` tables' namespace
and name columns — a real ECMA-335 tables-stream reader (coded-index and
heap-index widths computed from the stream's own row-count header, not
guessed), not a byte-pattern search. No IL method-body disassembly is
attempted here (a full second bytecode interpreter, comparable in scope to
the entire JVM Steps 1-2 combined, is out of scope for this pass); this
module can therefore only see *which types an assembly references or
defines*, never how they're called or with what arguments.

That scope boundary is exactly why `System.Security.Cryptography.CryptoConfig`
gets special handling: `CryptoConfig.CreateFromName(name)` is .NET's
late-bound, name-driven algorithm factory — structurally identical in spirit
to Java's `Class.forName`, except we can't even attempt to resolve its
argument without IL parsing. Referencing `CryptoConfig` at all is therefore
reported as `CoverageFlag.DOTNET_NAME_DRIVEN_CRYPTO` (an honest coverage
signal — "name-driven crypto access is possible here, we can't verify which
algorithm"), never as algorithm evidence naming any specific algorithm.

A reference to a concrete BCL algorithm type (`Aes`, `SHA256`, `RSA`, ...)
is real, if weak, evidence: the type is available, but not confirmed
instantiated or invoked (`SpecificAlgorithmTier.DECLARATION_ONLY` — the
weakest specific-algorithm tier this project's confidence table already
defines, matching QDrishti's own evidence-basis ranking exactly). A
reference to a crypto-namespace type this module doesn't recognize as a
concrete algorithm (`ICryptoTransform`, `HashAlgorithm`,
`SymmetricAlgorithm`, ...) is infrastructure, not itself an algorithm claim,
and is not reported — reporting it would repeat the exact "confidently
wrong" mistake `resolver.py`'s BouncyCastle validation caught (see ADR
0004's Step 2 addendum), just in the .NET side.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.dispatch.pe_structure import (
    SectionHeader,
    has_valid_pe_signature,
    parse_pe_headers,
    rva_to_offset,
)
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
    EvidenceType,
    Location,
    ProvidedBy,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)

_COM_DESCRIPTOR_DIRECTORY_INDEX = 14
_METADATA_MAGIC = b"BSJB"

# ECMA-335 II.22 table indices — only the ones needed to locate/size the
# tables this module reads (TypeRef/TypeDef/MethodDef/MemberRef/
# StandAloneSig) plus every table that sits between them in file order and
# must be skipped over correctly (row sizes only — contents unused).
_MODULE_TABLE = 0x00
_TYPEREF_TABLE = 0x01
_TYPEDEF_TABLE = 0x02
_FIELD_TABLE = 0x04
_METHODDEF_TABLE = 0x06
_PARAM_TABLE = 0x08
_INTERFACEIMPL_TABLE = 0x09
_MEMBERREF_TABLE = 0x0A
_CONSTANT_TABLE = 0x0B
_CUSTOMATTRIBUTE_TABLE = 0x0C
_FIELDMARSHAL_TABLE = 0x0D
_DECLSECURITY_TABLE = 0x0E
_CLASSLAYOUT_TABLE = 0x0F
_FIELDLAYOUT_TABLE = 0x10
_STANDALONESIG_TABLE = 0x11
_PROPERTY_TABLE = 0x17
_ASSEMBLY_TABLE = 0x20
_MODULEREF_TABLE = 0x1A
_ASSEMBLYREF_TABLE = 0x23
_TYPESPEC_TABLE = 0x1B

# ECMA-335 II.23.2.6 LocalVarSig leading byte.
_LOCAL_SIG_MAGIC = 0x07
# ECMA-335 II.23.1.16 method signature calling-convention flag bits.
_SIG_HASTHIS = 0x20
_SIG_GENERIC = 0x10
# ECMA-335 II.23.2.12 element-type bytes this module needs to recognize
# while skipping/inspecting a RetType (it never needs to fully decode a
# param type — ParamCount already comes from the signature header).
_ELEMENT_TYPE_VOID = 0x01
_ELEMENT_TYPE_BYREF = 0x10
_ELEMENT_TYPE_CMOD_REQD = 0x1F
_ELEMENT_TYPE_CMOD_OPT = 0x20
# CorILMethod_* flags (ECMA-335 II.25.4.4), fat method-header Flags word.
_COR_IL_METHOD_FAT_FORMAT = 0x03
_COR_IL_METHOD_TINY_FORMAT = 0x02
_COR_IL_METHOD_INIT_LOCALS = 0x10
# Metadata token top byte for a StandAloneSig row (used in a fat header's
# LocalVarSigTok); table index 0x11 shifted into the token's top byte.
_STANDALONESIG_TOKEN_TAG = _STANDALONESIG_TABLE << 24

_CRYPTO_NAMESPACE = "System.Security.Cryptography"
_NAME_DRIVEN_TYPE_NAME = "CryptoConfig"

# Concrete BCL algorithm types this module confidently names as an
# algorithm — deliberately excludes infrastructure/support types
# (CryptoConfig, ICryptoTransform, HashAlgorithm, SymmetricAlgorithm,
# CryptoStream, CryptographicException, ...), which are never themselves an
# algorithm claim.
_ALGORITHM_TYPE_NAMES: dict[str, str] = {
    "Aes": "AES",
    "DES": "DES",
    "TripleDES": "TripleDES",
    "RC2": "RC2",
    "Rijndael": "Rijndael",
    "RSA": "RSA",
    "DSA": "DSA",
    "ECDsa": "ECDSA",
    "ECDiffieHellman": "ECDH",
    "MD5": "MD5",
    "SHA1": "SHA1",
    "SHA256": "SHA256",
    "SHA384": "SHA384",
    "SHA512": "SHA512",
    "HMACMD5": "HMAC-MD5",
    "HMACSHA1": "HMAC-SHA1",
    "HMACSHA256": "HMAC-SHA256",
    "HMACSHA384": "HMAC-SHA384",
    "HMACSHA512": "HMAC-SHA512",
}


@dataclass(frozen=True)
class DotNetTypeReference:
    namespace: str
    name: str


@dataclass(frozen=True)
class MethodSignature:
    has_this: bool
    param_count: int
    returns_void: bool


@dataclass(frozen=True)
class CilMethodDecl:
    """A MethodDef row, with its IL body resolved if it has one. `il` is
    `None` for a method with RVA 0 (abstract/extern/P-Invoke — no managed
    body to analyze) or whose header failed to parse; `cil_flow.py`'s
    chain resolver simply cannot recurse into such a target, the same
    honest-stop behavior as reaching a provider-internal/BCL boundary."""

    owner_namespace: str
    owner_name: str
    name: str
    signature: MethodSignature
    local_count: int
    il: bytes | None


@dataclass(frozen=True)
class MemberRefRow:
    """A MemberRef row — a call/callvirt/newobj target outside this
    assembly (or, in principle, a field reference; `signature` is `None`
    when the blob doesn't parse as a method signature, e.g. a genuine
    FieldSig, so callers never mistake a field reference for a callable
    method)."""

    owner_name: str
    name: str
    signature: MethodSignature | None
    # The declaring type's namespace, so `System.Security.Cryptography.RSA` is not confused
    # with an application's own `RSA`. Empty when the parent is not a TypeRef/TypeDef.
    owner_namespace: str = ""


@dataclass(frozen=True)
class DotNetMetadata:
    type_references: tuple[DotNetTypeReference, ...]  # from the TypeRef table
    type_definitions: tuple[DotNetTypeReference, ...]  # from the TypeDef table
    # both keyed by 1-based RID (row order in each table).
    methods_by_rid: dict[int, CilMethodDecl] = field(default_factory=dict)
    member_refs_by_rid: dict[int, MemberRefRow] = field(default_factory=dict)
    # file offset of the "#US" (User String) heap, for `read_user_string`
    # to resolve `ldstr` operand tokens against — `None` if the stream
    # isn't present at all (an assembly with no string literals anywhere).
    user_strings_offset: int | None = None


def read_user_string(data: bytes, us_stream_offset: int | None, index: int) -> str:
    """ECMA-335 II.24.2.4 `#US` heap: a compressed-length-prefixed
    UTF-16LE string, where the encoded length includes one trailing
    "contains special characters" flag byte that isn't part of the
    string's own content. Returns `""` for index 0 (the heap's reserved
    empty entry) or any malformed/out-of-bounds entry — never raises."""
    if us_stream_offset is None or index == 0:
        return ""
    parsed = _decode_compressed_uint(data, us_stream_offset + index)
    if parsed is None:
        return ""
    length, start = parsed
    char_bytes = length - 1  # the trailing flag byte isn't string content
    if char_bytes < 0 or start + char_bytes > len(data):
        return ""
    if char_bytes == 0:
        return ""
    try:
        return data[start : start + char_bytes].decode("utf-16-le")
    except UnicodeDecodeError:
        return ""


def _decode_compressed_uint(blob: bytes, pos: int) -> tuple[int, int] | None:
    """ECMA-335 II.23.2 compressed unsigned integer. Returns `(value,
    next_pos)`, or `None` if truncated or the leading byte's top bits are
    the reserved 0xE0-0xFF range."""
    if pos >= len(blob):
        return None
    b0 = blob[pos]
    if b0 & 0x80 == 0:
        return b0, pos + 1
    if b0 & 0xC0 == 0x80:
        if pos + 1 >= len(blob):
            return None
        return ((b0 & 0x3F) << 8) | blob[pos + 1], pos + 2
    if b0 & 0xE0 == 0xC0:
        if pos + 3 >= len(blob):
            return None
        value = ((b0 & 0x1F) << 24) | (blob[pos + 1] << 16) | (blob[pos + 2] << 8) | blob[pos + 3]
        return value, pos + 4
    return None


def parse_method_signature(blob: bytes) -> MethodSignature | None:
    """Parses just enough of a `MethodDefSig`/`MethodRefSig` (ECMA-335
    II.23.2.1/.2) to know `HASTHIS`, the fixed parameter count, and
    whether the return type is void — everything `cil_flow.py`'s stack
    simulator needs for call-site pop/push accounting. Deliberately does
    **not** decode individual parameter types: `ParamCount` already comes
    straight from the signature header, so nothing downstream needs a
    per-parameter type walk. Returns `None` for a `FieldSig` (leading byte
    `0x06` exactly — not a valid method calling-convention byte) or any
    truncated/malformed encoding."""
    if not blob:
        return None
    calling_convention = blob[0]
    if calling_convention == 0x06:
        return None  # FieldSig, not a method signature
    pos = 1
    has_this = bool(calling_convention & _SIG_HASTHIS)
    if calling_convention & _SIG_GENERIC:
        generic = _decode_compressed_uint(blob, pos)
        if generic is None:
            return None
        _, pos = generic
    parsed_param_count = _decode_compressed_uint(blob, pos)
    if parsed_param_count is None:
        return None
    param_count, pos = parsed_param_count
    # RetType: CustomMod* (BYREF)? Type — only the leading element-type
    # byte (after skipping any CustomMods/BYREF marker) is inspected, to
    # tell VOID apart from everything else.
    while pos < len(blob) and blob[pos] in (_ELEMENT_TYPE_CMOD_REQD, _ELEMENT_TYPE_CMOD_OPT):
        pos += 1
        skipped_token = _decode_compressed_uint(blob, pos)
        if skipped_token is None:
            return None
        _, pos = skipped_token
    if pos < len(blob) and blob[pos] == _ELEMENT_TYPE_BYREF:
        pos += 1
    if pos >= len(blob):
        return None
    returns_void = blob[pos] == _ELEMENT_TYPE_VOID
    return MethodSignature(has_this=has_this, param_count=param_count, returns_void=returns_void)


def parse_local_var_sig(blob: bytes) -> int | None:
    """ECMA-335 II.23.2.6 `LocalVarSig`: only the local slot *count* is
    needed (for slot-array sizing) — individual local types are never
    inspected, matching `parse_method_signature`'s own scope boundary."""
    if not blob or blob[0] != _LOCAL_SIG_MAGIC:
        return None
    parsed = _decode_compressed_uint(blob, 1)
    if parsed is None:
        return None
    count, _ = parsed
    return count


def _read_method_body(
    data: bytes, sections: tuple[SectionHeader, ...], rva: int
) -> tuple[bytes, int] | None:
    """Returns `(il_bytes, local_var_sig_token)` for a MethodDef's body —
    `local_var_sig_token` is 0 when the method declares no locals (tiny
    format always; fat format when `LocalVarSigTok` is 0). Returns `None`
    for `rva == 0` (no managed body — abstract/extern/P-Invoke) or any
    unparseable/truncated header, never raising."""
    if rva == 0:
        return None
    offset = rva_to_offset(rva, sections)
    if offset is None or offset >= len(data):
        return None
    header_byte = data[offset]
    fmt = header_byte & 0x03
    if fmt == _COR_IL_METHOD_TINY_FORMAT:
        code_size = header_byte >> 2
        code_start = offset + 1
        if code_start + code_size > len(data):
            return None
        return data[code_start : code_start + code_size], 0
    if fmt == _COR_IL_METHOD_FAT_FORMAT:
        if offset + 12 > len(data):
            return None
        (flags_word,) = struct.unpack_from("<H", data, offset)
        header_size_dwords = (flags_word >> 12) & 0x0F
        header_len = header_size_dwords * 4
        if header_len < 12:
            return None  # malformed — fat header is always >= 12 bytes
        (code_size,) = struct.unpack_from("<I", data, offset + 4)
        (local_var_sig_tok,) = struct.unpack_from("<I", data, offset + 8)
        code_start = offset + header_len
        if code_start + code_size > len(data):
            return None
        return data[code_start : code_start + code_size], local_var_sig_tok
    return None  # neither tiny nor fat format bit pattern — malformed


def parse_dotnet_metadata(data: bytes) -> DotNetMetadata | None:
    """Returns `None` for anything that isn't a well-formed-enough managed
    PE to read `TypeRef`/`TypeDef` from — never raises (all input is
    hostile, same discipline as `classfile.py`)."""
    try:
        return _parse_dotnet_metadata(data)
    except (struct.error, IndexError, ValueError):
        return None


def _parse_dotnet_metadata(data: bytes) -> DotNetMetadata | None:
    if not has_valid_pe_signature(data):
        return None
    headers = parse_pe_headers(data)
    if headers is None:
        return None
    if len(headers.data_directories) <= _COM_DESCRIPTOR_DIRECTORY_INDEX:
        return None
    clr_rva, clr_size = headers.data_directories[_COM_DESCRIPTOR_DIRECTORY_INDEX]
    if clr_rva == 0 or clr_size == 0:
        return None  # native PE, no CLR header at all

    cor20_offset = rva_to_offset(clr_rva, headers.sections)
    if cor20_offset is None or cor20_offset + 24 > len(data):
        return None
    # COR20 header: cb(4) MajorRuntimeVersion(2) MinorRuntimeVersion(2)
    # MetaData RVA(4) MetaData Size(4) — MetaData directory starts at +8.
    metadata_rva, metadata_size = struct.unpack_from("<II", data, cor20_offset + 8)
    metadata_offset = rva_to_offset(metadata_rva, headers.sections)
    if metadata_offset is None or metadata_offset + metadata_size > len(data):
        return None
    return _parse_metadata_root(data, metadata_offset, headers.sections)


def _parse_metadata_root(
    data: bytes, offset: int, sections: tuple[SectionHeader, ...]
) -> DotNetMetadata | None:
    if offset + 16 > len(data) or data[offset : offset + 4] != _METADATA_MAGIC:
        return None
    # magic(4) MajorVersion(2) MinorVersion(2) Reserved(4) VersionLength(4) VersionString(padded)
    (version_length,) = struct.unpack_from("<I", data, offset + 12)
    pos = offset + 16 + version_length
    if pos + 4 > len(data):
        return None
    # Flags(2) Streams(2)
    (stream_count,) = struct.unpack_from("<H", data, pos + 2)
    pos += 4

    streams: dict[str, tuple[int, int]] = {}
    for _ in range(stream_count):
        if pos + 8 > len(data):
            return None
        stream_offset, stream_size = struct.unpack_from("<II", data, pos)
        pos += 8
        name_end = data.find(b"\x00", pos, min(pos + 32, len(data)))
        if name_end == -1:
            return None
        name = data[pos:name_end].decode("ascii", errors="replace")
        pos = (name_end + 1 + 3) & ~3  # null terminator, then align to 4 bytes
        streams[name] = (offset + stream_offset, stream_size)

    tables_stream = streams.get("#~") or streams.get("#-")
    strings_stream = streams.get("#Strings")
    if tables_stream is None or strings_stream is None:
        return DotNetMetadata(type_references=(), type_definitions=())
    blob_stream = streams.get("#Blob")
    us_stream = streams.get("#US")
    us_offset = us_stream[0] if us_stream is not None else None

    return _parse_tables(data, tables_stream, strings_stream, blob_stream, us_offset, sections)


def _parse_tables(
    data: bytes,
    tables_stream: tuple[int, int],
    strings_stream: tuple[int, int],
    blob_stream: tuple[int, int] | None,
    us_offset: int | None,
    sections: tuple[SectionHeader, ...],
) -> DotNetMetadata:
    t_offset, _t_size = tables_stream
    empty = DotNetMetadata(type_references=(), type_definitions=())
    if t_offset + 24 > len(data):
        return empty
    # Reserved(4) MajorVersion(1) MinorVersion(1) HeapSizes(1) Reserved2(1)
    # Valid(8, bitmask of present tables) Sorted(8)
    heap_sizes = data[t_offset + 6]
    (valid,) = struct.unpack_from("<Q", data, t_offset + 8)
    pos = t_offset + 24

    row_counts: dict[int, int] = {}
    for table_index in range(64):
        if valid & (1 << table_index):
            if pos + 4 > len(data):
                return empty
            (row_counts[table_index],) = struct.unpack_from("<I", data, pos)
            pos += 4

    str_width = 4 if heap_sizes & 0x1 else 2
    guid_width = 4 if heap_sizes & 0x2 else 2
    blob_width = 4 if heap_sizes & 0x4 else 2
    strings_offset, _strings_size = strings_stream
    blob_offset = blob_stream[0] if blob_stream is not None else None

    def read_string(index: int) -> str:
        if index == 0:
            return ""
        str_offset = strings_offset + index
        if str_offset >= len(data):
            return ""
        end = data.find(b"\x00", str_offset)
        if end == -1:
            return ""
        return data[str_offset:end].decode("utf-8", errors="replace")

    def read_blob(index: int) -> bytes:
        if index == 0 or blob_offset is None:
            return b""
        length = _decode_compressed_uint(data, blob_offset + index)
        if length is None:
            return b""
        blob_len, blob_start = length
        if blob_start + blob_len > len(data):
            return b""
        return data[blob_start : blob_start + blob_len]

    def simple_index_width(table: int) -> int:
        return 4 if row_counts.get(table, 0) >= (1 << 16) else 2

    def coded_index_width(tag_bits: int, tables: tuple[int, ...]) -> int:
        max_rows = max((row_counts.get(t, 0) for t in tables), default=0)
        return 4 if max_rows >= (1 << (16 - tag_bits)) else 2

    def read_index(p: int, width: int) -> int:
        if p + width > len(data):
            raise IndexError("truncated metadata table row")
        value: int
        if width == 4:
            (value,) = struct.unpack_from("<I", data, p)
        else:
            (value,) = struct.unpack_from("<H", data, p)
        return value

    # Module (table 0) precedes TypeRef in table order — must be skipped
    # over, not parsed, to reach TypeRef's row bytes.
    # Row: Generation(2) Name(str) Mvid(guid) EncId(guid) EncBaseId(guid)
    if _MODULE_TABLE in row_counts:
        module_row_size = 2 + str_width + 3 * guid_width
        pos += row_counts[_MODULE_TABLE] * module_row_size

    type_refs: list[DotNetTypeReference] = []
    resolution_scope_width = coded_index_width(
        2, (_MODULE_TABLE, _MODULEREF_TABLE, _ASSEMBLYREF_TABLE, _TYPEREF_TABLE)
    )
    if _TYPEREF_TABLE in row_counts:
        row_size = resolution_scope_width + 2 * str_width
        count = row_counts[_TYPEREF_TABLE]
        if pos + count * row_size <= len(data):
            for i in range(count):
                row_pos = pos + i * row_size
                name_idx = read_index(row_pos + resolution_scope_width, str_width)
                ns_idx = read_index(row_pos + resolution_scope_width + str_width, str_width)
                type_refs.append(
                    DotNetTypeReference(namespace=read_string(ns_idx), name=read_string(name_idx))
                )
        pos += count * row_size

    type_defs: list[DotNetTypeReference] = []
    type_def_method_lists: list[int] = []
    type_def_or_ref_width = coded_index_width(2, (_TYPEDEF_TABLE, _TYPEREF_TABLE, _TYPESPEC_TABLE))
    field_list_width = simple_index_width(_FIELD_TABLE)
    method_list_width = simple_index_width(_METHODDEF_TABLE)
    if _TYPEDEF_TABLE in row_counts:
        # Row: Flags(4) TypeName(str) TypeNamespace(str) Extends(coded)
        # FieldList(simple) MethodList(simple)
        type_def_row_size = (
            4 + 2 * str_width + type_def_or_ref_width + field_list_width + method_list_width
        )
        count = row_counts[_TYPEDEF_TABLE]
        method_list_pos = 4 + 2 * str_width + type_def_or_ref_width + field_list_width
        if pos + count * type_def_row_size <= len(data):
            for i in range(count):
                row_pos = pos + i * type_def_row_size
                name_idx = read_index(row_pos + 4, str_width)
                ns_idx = read_index(row_pos + 4 + str_width, str_width)
                type_defs.append(
                    DotNetTypeReference(namespace=read_string(ns_idx), name=read_string(name_idx))
                )
                method_list = read_index(row_pos + method_list_pos, method_list_width)
                type_def_method_lists.append(method_list)
        pos += count * type_def_row_size

    # Field (0x04) sits between TypeDef and MethodDef — skipped over (its
    # contents are never needed): Flags(2) Name(str) Signature(blob).
    if _FIELD_TABLE in row_counts:
        field_row_size = 2 + str_width + blob_width
        pos += row_counts[_FIELD_TABLE] * field_row_size

    # (rva, name_idx, signature_blob_idx) per row, in row order (RID = index + 1).
    method_rows: list[tuple[int, int, int]] = []
    if _METHODDEF_TABLE in row_counts:
        # Row: RVA(4) ImplFlags(2) Flags(2) Name(str) Signature(blob) ParamList(simple)
        param_list_width = simple_index_width(_PARAM_TABLE)
        method_row_size = 4 + 2 + 2 + str_width + blob_width + param_list_width
        count = row_counts[_METHODDEF_TABLE]
        if pos + count * method_row_size <= len(data):
            for i in range(count):
                row_pos = pos + i * method_row_size
                (rva,) = struct.unpack_from("<I", data, row_pos)
                name_idx = read_index(row_pos + 8, str_width)
                sig_idx = read_index(row_pos + 8 + str_width, blob_width)
                method_rows.append((rva, name_idx, sig_idx))
        pos += count * method_row_size

    # Param (0x08) — skipped: Flags(2) Sequence(2) Name(str).
    if _PARAM_TABLE in row_counts:
        param_row_size = 2 + 2 + str_width
        pos += row_counts[_PARAM_TABLE] * param_row_size

    # InterfaceImpl (0x09) — skipped: Class(simple TypeDef) Interface(coded TypeDefOrRefOrSpec).
    if _INTERFACEIMPL_TABLE in row_counts:
        typedef_width = simple_index_width(_TYPEDEF_TABLE)
        interface_width = coded_index_width(2, (_TYPEDEF_TABLE, _TYPEREF_TABLE, _TYPESPEC_TABLE))
        pos += row_counts[_INTERFACEIMPL_TABLE] * (typedef_width + interface_width)

    member_refs_by_rid: dict[int, MemberRefRow] = {}
    if _MEMBERREF_TABLE in row_counts:
        # Row: Class(coded MemberRefParent) Name(str) Signature(blob).
        # MemberRefParent tag order (ECMA-335 II.24.2.6): 0=TypeDef,
        # 1=TypeRef, 2=ModuleRef, 3=MethodDef, 4=TypeSpec.
        parent_width = coded_index_width(
            3, (_TYPEDEF_TABLE, _TYPEREF_TABLE, _MODULEREF_TABLE, _METHODDEF_TABLE, _TYPESPEC_TABLE)
        )
        member_ref_row_size = parent_width + str_width + blob_width
        count = row_counts[_MEMBERREF_TABLE]
        if pos + count * member_ref_row_size <= len(data):
            for i in range(count):
                row_pos = pos + i * member_ref_row_size
                coded = read_index(row_pos, parent_width)
                tag = coded & 0x7
                rid = coded >> 3
                owner_name = ""
                owner_namespace = ""
                if tag == 0 and 1 <= rid <= len(type_defs):
                    owner_name = type_defs[rid - 1].name
                    owner_namespace = type_defs[rid - 1].namespace
                elif tag == 1 and 1 <= rid <= len(type_refs):
                    owner_name = type_refs[rid - 1].name
                    owner_namespace = type_refs[rid - 1].namespace
                name_idx = read_index(row_pos + parent_width, str_width)
                sig_idx = read_index(row_pos + parent_width + str_width, blob_width)
                signature = parse_method_signature(read_blob(sig_idx))
                member_refs_by_rid[i + 1] = MemberRefRow(
                    owner_name=owner_name,
                    name=read_string(name_idx),
                    signature=signature,
                    owner_namespace=owner_namespace,
                )
        pos += count * member_ref_row_size

    # Constant (0x0B) — skipped: Type(1) Padding(1) Parent(coded HasConstant) Value(blob).
    if _CONSTANT_TABLE in row_counts:
        has_constant_width = coded_index_width(2, (_FIELD_TABLE, _PARAM_TABLE, _PROPERTY_TABLE))
        pos += row_counts[_CONSTANT_TABLE] * (2 + has_constant_width + blob_width)

    # CustomAttribute (0x0C) — skipped: Parent(coded HasCustomAttribute)
    # Type(coded CustomAttributeType) Value(blob). HasCustomAttribute's
    # table list is long (ECMA-335 II.24.2.6) but only row *counts* matter
    # here, not which table a given row's Parent actually points at.
    if _CUSTOMATTRIBUTE_TABLE in row_counts:
        has_custom_attribute_width = coded_index_width(
            5,
            (
                _METHODDEF_TABLE,
                _FIELD_TABLE,
                _TYPEREF_TABLE,
                _TYPEDEF_TABLE,
                _PARAM_TABLE,
                _INTERFACEIMPL_TABLE,
                _MEMBERREF_TABLE,
                _MODULE_TABLE,
                _DECLSECURITY_TABLE,
                _PROPERTY_TABLE,
                _STANDALONESIG_TABLE,
                _MODULEREF_TABLE,
                _TYPESPEC_TABLE,
                _ASSEMBLY_TABLE,
                _ASSEMBLYREF_TABLE,
            ),
        )
        custom_attribute_type_width = coded_index_width(3, (_METHODDEF_TABLE, _MEMBERREF_TABLE))
        pos += row_counts[_CUSTOMATTRIBUTE_TABLE] * (
            has_custom_attribute_width + custom_attribute_type_width + blob_width
        )

    # FieldMarshal (0x0D) — skipped: Parent(coded HasFieldMarshal) NativeType(blob).
    if _FIELDMARSHAL_TABLE in row_counts:
        has_field_marshal_width = coded_index_width(1, (_FIELD_TABLE, _PARAM_TABLE))
        pos += row_counts[_FIELDMARSHAL_TABLE] * (has_field_marshal_width + blob_width)

    # DeclSecurity (0x0E) — skipped: Action(2) Parent(coded HasDeclSecurity) PermissionSet(blob).
    if _DECLSECURITY_TABLE in row_counts:
        has_decl_security_width = coded_index_width(
            2, (_TYPEDEF_TABLE, _METHODDEF_TABLE, _ASSEMBLY_TABLE)
        )
        pos += row_counts[_DECLSECURITY_TABLE] * (2 + has_decl_security_width + blob_width)

    # ClassLayout (0x0F) — skipped: PackingSize(2) ClassSize(4) Parent(simple TypeDef).
    if _CLASSLAYOUT_TABLE in row_counts:
        typedef_width_cl = simple_index_width(_TYPEDEF_TABLE)
        pos += row_counts[_CLASSLAYOUT_TABLE] * (6 + typedef_width_cl)

    # FieldLayout (0x10) — skipped: Offset(4) Field(simple Field).
    if _FIELDLAYOUT_TABLE in row_counts:
        field_width_fl = simple_index_width(_FIELD_TABLE)
        pos += row_counts[_FIELDLAYOUT_TABLE] * (4 + field_width_fl)

    standalone_sig_blobs: dict[int, bytes] = {}
    if _STANDALONESIG_TABLE in row_counts:
        # Row: Signature(blob) only.
        count = row_counts[_STANDALONESIG_TABLE]
        if pos + count * blob_width <= len(data):
            for i in range(count):
                sig_idx = read_index(pos + i * blob_width, blob_width)
                standalone_sig_blobs[i + 1] = read_blob(sig_idx)

    # Attribute each MethodDef row (1-based RID = row order) to its owning
    # TypeDef via the MethodList "list run" convention (ECMA-335 II.22.37):
    # type i owns RIDs [MethodList[i], MethodList[i+1]) — non-decreasing
    # across rows, so a simple boundary walk suffices.
    method_owner: dict[int, DotNetTypeReference] = {}
    method_def_count = row_counts.get(_METHODDEF_TABLE, 0)
    for i, start in enumerate(type_def_method_lists):
        is_last = i + 1 >= len(type_def_method_lists)
        end = method_def_count + 1 if is_last else type_def_method_lists[i + 1]
        for rid in range(start, end):
            if 1 <= rid <= method_def_count:
                method_owner[rid] = type_defs[i]

    methods_by_rid: dict[int, CilMethodDecl] = {}
    for i, (rva, name_idx, sig_idx) in enumerate(method_rows):
        rid = i + 1
        signature = parse_method_signature(read_blob(sig_idx))
        if signature is None:
            continue  # malformed/unrecognized signature — an honest gap, not a guess
        owner = method_owner.get(rid, DotNetTypeReference(namespace="", name=""))
        body = _read_method_body(data, sections, rva)
        il: bytes | None = None
        local_count = 0
        if body is not None:
            il, local_var_sig_tok = body
            is_standalone_sig_token = (local_var_sig_tok & 0xFF000000) == _STANDALONESIG_TOKEN_TAG
            if local_var_sig_tok != 0 and is_standalone_sig_token:
                local_sig_rid = local_var_sig_tok & 0x00FFFFFF
                local_count = parse_local_var_sig(standalone_sig_blobs.get(local_sig_rid, b"")) or 0
        methods_by_rid[rid] = CilMethodDecl(
            owner_namespace=owner.namespace,
            owner_name=owner.name,
            name=read_string(name_idx),
            signature=signature,
            local_count=local_count,
            il=il,
        )

    return DotNetMetadata(
        type_references=tuple(type_refs),
        type_definitions=tuple(type_defs),
        methods_by_rid=methods_by_rid,
        member_refs_by_rid=member_refs_by_rid,
        user_strings_offset=us_offset,
    )


@dataclass(frozen=True)
class DotNetAnalysisResult:
    evidence: tuple[EvidenceRecord, ...]
    coverage: tuple[CoverageRecord, ...]


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"m2-dotnet-{counter[0]}"


def analyze_dotnet_metadata(
    data: bytes, artifact_path: str, containment_chain: tuple[str, ...]
) -> DotNetAnalysisResult:
    metadata = parse_dotnet_metadata(data)
    if metadata is None:
        return DotNetAnalysisResult(evidence=(), coverage=())

    id_counter = [0]
    evidence: list[EvidenceRecord] = []
    coverage: list[CoverageRecord] = []
    seen_algorithms: set[str] = set()
    name_driven = False

    for ref in (*metadata.type_references, *metadata.type_definitions):
        if ref.namespace != _CRYPTO_NAMESPACE:
            continue
        if ref.name == _NAME_DRIVEN_TYPE_NAME:
            name_driven = True
            continue
        algorithm = _ALGORITHM_TYPE_NAMES.get(ref.name)
        if algorithm is None or algorithm in seen_algorithms:
            continue
        seen_algorithms.add(algorithm)
        evidence.append(
            build_algorithm_evidence(
                evidence_id=_next_id(id_counter),
                artifact_path=artifact_path,
                containment_chain=containment_chain,
                location=Location(),
                algorithm=SpecificAlgorithm(name=algorithm),
                evidence_type=EvidenceType.STATIC,
                producer_module="M2",
                producer_tier=SpecificAlgorithmTier.DECLARATION_ONLY,
                confidence=score(SpecificAlgorithmTier.DECLARATION_ONLY, 0),
                operation="type reference",
                detection_method="dotnet-metadata:typeref",
                provided_by=ProvidedBy(name=".NET BCL", ecosystem="dotnet"),
            )
        )

    if name_driven:
        coverage.append(CoverageRecord(CoverageFlag.DOTNET_NAME_DRIVEN_CRYPTO))
    if evidence:
        coverage.append(CoverageRecord(CoverageFlag.DOTNET_PROVIDED_CATALOG))

    return DotNetAnalysisResult(evidence=tuple(evidence), coverage=tuple(coverage))
