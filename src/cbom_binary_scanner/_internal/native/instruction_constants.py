"""N3c: identify algorithms from constants inside instructions.

N3 finds constants only as contiguous byte tables, but compilers emit them as
instruction operands. MD5's 64-word table is contiguous in 0 of 52 stripped
corpus archives, so stripped MD5, SHA-1, SHA-224/384/512-t, RIPEMD-160,
SipHash and Poly1305 were missed. Prior art (capa, findcrypt):
docs/research/0006-instruction-constant-identification.md.

How it works:
- Operand values: Capstone collects immediates and memory displacements
  (MD5 constants end up in `lea` displacements). On Arm, `MOVZ/MOVK/MOVN`
  and `MOVW/MOVT` pairs are reassembled and literal-pool loads are read.
- Function scope: rules apply per function (`functions.py`), as in capa.
- Exact widths: 32-bit rules match only 32-bit operands, 64-bit only 64-bit,
  since SHA-512's IV contains SHA-256's. On 32-bit targets a 64-bit word
  counts if both halves appear in one function.
- Distinguishing words only: constants shared between algorithms (MD-family
  IVs, SHA-512/BLAKE2b, SHA-256/BLAKE2s) are not used.
- x86 prefilter: functions whose bytes lack enough rule words are not
  disassembled. Arm is always decoded.
"""

from __future__ import annotations

import bisect
import importlib.util
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache

import yara

from cbom_binary_scanner._internal.native.ar_archive import archive_members, is_archive
from cbom_binary_scanner._internal.native.binary_image import ImageFormat, read_image
from cbom_binary_scanner._internal.native.functions import FunctionScope, code_scopes
from cbom_binary_scanner._internal.x1 import derivations as d

_M32 = 0xFFFFFFFF
_M64 = (1 << 64) - 1
# A function is decoded at most this far. Real hash compression functions are
# a few KiB even fully unrolled; this bounds a hostile "one giant function".
_MAX_SCOPE_BYTES = 1 << 20


@dataclass(frozen=True)
class OperandRule:
    """Names `registry_ref` if `min_distinct` of `words`, and no `vetoed`, occur in one function."""

    name: str
    registry_ref: str
    words: frozenset[int]
    width: int  # 32 or 64
    min_distinct: int
    vetoed: frozenset[int] = frozenset()
    packed: tuple[tuple[int, int, int], ...] = ()
    """`(value64, low word, high word)`: two consecutive words of an initial
    value as one 64-bit immediate. Compilers merge adjacent 32-bit constant
    stores into one (`movabs rax, 0x367cd507c1059ed8` writes SHA-224's H0 and
    H1 at once) — measured in the stripped mbedTLS and wolfSSL SHA-224. Only
    these exact pairs count: splitting *every* 64-bit operand into halves would
    read SHA-384's IV, whose low halves are SHA-224's IV, as SHA-224."""


def _packed_pairs(ordered: tuple[int, ...]) -> tuple[tuple[int, int, int], ...]:
    return tuple(
        (ordered[i] | ordered[i + 1] << 32, ordered[i], ordered[i + 1])
        for i in range(len(ordered) - 1)
    )


def _words(raw: bytes, width: int) -> frozenset[int]:
    step = width // 8
    return frozenset(int.from_bytes(raw[i : i + step], "little") for i in range(0, len(raw), step))


@cache
def operand_rules() -> tuple[OperandRule, ...]:
    """The rules. Thresholds are quorums, so implementations split across helpers still match."""
    _, ripemd_right = d.compute_ripemd160_round_constants()
    ripemd_exclusive = frozenset(w for w in ripemd_right if w) | {0xA953FD4E}
    poly_halves, poly_limbs = d.compute_poly1305_clamp_words()
    salsa_sigma = d.compute_salsa20_constant_words(d.SALSA20_SIGMA)
    salsa_tau = d.compute_salsa20_constant_words(d.SALSA20_TAU)
    return (
        # MD5's sine table: 64 words no other algorithm uses (RFC 1321 §3.4).
        OperandRule("md5-sine-table", "md5", _words(d.compute_md5_t_table(), 32), 32, 12),
        # SHA-1's four round constants. RIPEMD-160's left line shares three of
        # them, never CA62C1D6; its right-line words veto the match outright.
        OperandRule(
            "sha1-round-constants",
            "sha-1",
            frozenset(d.compute_sha1_round_constants()),
            32,
            4,
            vetoed=ripemd_exclusive,
        ),
        OperandRule("ripemd160-right-line", "ripemd-160", ripemd_exclusive, 32, 4),
        OperandRule(
            "sha256-round-constants",
            "sha-256",
            _words(d.compute_sha256_round_constants(), 32),
            32,
            16,
        ),
        # SHA-224 shares SHA-256's round constants; only its IV is its own.
        OperandRule(
            "sha224-initial-value",
            "sha-224",
            frozenset(d.compute_sha224_initial_words()),
            32,
            6,
            packed=_packed_pairs(d.compute_sha224_initial_words()),
        ),
        OperandRule(
            "sha512-round-constants",
            "sha-512",
            _words(d.compute_sha512_round_constants(), 64),
            64,
            16,
        ),
        OperandRule(
            "sha384-initial-value", "sha-384", _words(d.compute_sha384_initial_hash(), 64), 64, 6
        ),
        OperandRule(
            "sha512-224-initial-value",
            "sha-512/224",
            frozenset(d.compute_sha512t_initial_words(224)),
            64,
            6,
        ),
        OperandRule(
            "sha512-256-initial-value",
            "sha-512/256",
            frozenset(d.compute_sha512t_initial_words(256)),
            64,
            6,
        ),
        OperandRule(
            "siphash-initial-value", "siphash", frozenset(d.compute_siphash_initial_words()), 64, 3
        ),
        # Poly1305's clamp of r, as 64-bit halves or as poly1305-donna-32's
        # 26-bit limb masks. One 64-bit half suffices: implementations clamp
        # the high half with a shift or with the low mask and a second AND, so
        # only one may appear as an operand (BoringSSL), and a 64-bit operand
        # with this exact shape has no other known use.
        OperandRule("poly1305-clamp-64", "poly1305", frozenset(poly_halves), 64, 1),
        OperandRule("poly1305-clamp-26bit-limbs", "poly1305", frozenset(poly_limbs), 32, 4),
        # The Salsa20/ChaCha block constants as the state's first words — the
        # form `-Os` leaves them in, where `-O2` keeps a 16-byte table that
        # N3 matches. All four words: each alone is just four ASCII letters.
        OperandRule(
            "salsa20-family-sigma",
            "salsa20-family",
            frozenset(salsa_sigma),
            32,
            4,
            packed=_packed_pairs(salsa_sigma),
        ),
        OperandRule(
            "salsa20-family-tau",
            "salsa20-family",
            frozenset(salsa_tau),
            32,
            4,
            packed=_packed_pairs(salsa_tau),
        ),
    )


@dataclass(frozen=True)
class InstructionConstantHit:
    registry_ref: str
    rule: str
    offset: int  # file offset of the first contributing instruction
    scope_start: int
    matched: int
    total: int


def capstone_available() -> bool:
    return importlib.util.find_spec("capstone") is not None


# --- Architecture -------------------------------------------------------------


@dataclass(frozen=True)
class _Arch:
    name: str  # "x86", "x64", "arm64", "arm", "thumb"
    bits: int


_ELF_MACHINES = {3: ("x86", 32), 62: ("x64", 64), 40: ("arm", 32), 183: ("arm64", 64)}
_PE_MACHINES = {
    0x14C: ("x86", 32),
    0x8664: ("x64", 64),
    0xAA64: ("arm64", 64),
    0x1C4: ("thumb", 32),
}
_MACHO_CPUS = {0x01000007: ("x64", 64), 0x0100000C: ("arm64", 64), 7: ("x86", 32)}


def _arch_of(data: bytes, base: int = 0, size: int | None = None) -> tuple[_Arch, ...]:
    """Decoding modes to try for the image at `base`; empty if unsupported.

    Arm32 code may be Arm or Thumb, so both are tried; quorums make chance matches unlikely."""
    image = read_image(data, base, size)
    if image is not None and image.format is ImageFormat.ELF:
        if not image.little_endian:
            return ()  # big-endian targets: no decoder wired yet
        found = _ELF_MACHINES.get(image.machine)
        if found is None:
            return ()
        if found[0] == "arm":
            return (_Arch("arm", 32), _Arch("thumb", 32))
        return (_Arch(*found),)
    if image is not None:
        found = _PE_MACHINES.get(image.machine)
        return (_Arch(*found),) if found else ()
    head = data[base : base + 8]
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") and len(head) == 8:
        found = _MACHO_CPUS.get(int.from_bytes(head[4:8], "little"))
        return (_Arch(*found),) if found else ()
    return ()


def _arch_regions(data: bytes) -> list[tuple[int, int, tuple[_Arch, ...]]]:
    """`(start, end, modes)` over `data`: one region, or one per archive member."""
    if not is_archive(data):
        return [(0, len(data), _arch_of(data))]
    return [
        (m.start, m.start + m.size, _arch_of(data, m.start, m.size)) for m in archive_members(data)
    ]


# --- Operand extraction --------------------------------------------------------


@dataclass
class _Operands:
    """Operand values seen in one function, by width, with first-seen positions."""

    w32: dict[int, int]
    w64: dict[int, int]

    def add(self, value: int, offset: int) -> None:
        if -(1 << 31) <= value <= _M32:
            self.w32.setdefault(value & _M32, offset)
        else:
            self.w64.setdefault(value & _M64, offset)

    def add64(self, value: int, offset: int) -> None:
        self.w64.setdefault(value & _M64, offset)


def _x86_operands(md: object, code: bytes, base: int, out: _Operands) -> None:
    import capstone.x86 as x86

    for insn in md.disasm(code, base):  # type: ignore[attr-defined]
        if insn.id == 0:  # a SKIPDATA pseudo-instruction: bytes, no operands
            continue
        for op in insn.operands:
            if op.type == x86.X86_OP_IMM:
                # `movabs r64, imm64` is the only genuinely 64-bit immediate;
                # every other imm is a sign-extended 8/16/32-bit field.
                if insn.imm_size == 8:
                    out.add64(op.imm, insn.address)
                else:
                    out.add(op.imm, insn.address)
            elif op.type == x86.X86_OP_MEM and op.mem.disp:
                out.add(op.mem.disp, insn.address)


def _read_literal(data: bytes, offset: int, size: int) -> int | None:
    if offset >= 0 and offset + size <= len(data):
        return int.from_bytes(data[offset : offset + size], "little")
    return None


def _arm64_operands(md: object, data: bytes, start: int, end: int, out: _Operands) -> None:
    import capstone.arm64 as a64

    registers: dict[int, int] = {}
    for insn in md.disasm(data[start:end], start):  # type: ignore[attr-defined]
        if insn.id == 0:
            continue
        ops = insn.operands
        if not ops:
            continue
        dest = ops[0]
        wide = dest.type == a64.ARM64_OP_REG and insn.reg_name(dest.reg).startswith("x")
        if (
            insn.id in (a64.ARM64_INS_MOVZ, a64.ARM64_INS_MOV, a64.ARM64_INS_MOVN)
            and len(ops) == 2
            and ops[1].type == a64.ARM64_OP_IMM
        ):
            value = ops[1].imm << (ops[1].shift.value if ops[1].shift.type else 0)
            if insn.id == a64.ARM64_INS_MOVN:
                value = ~value
            registers[dest.reg] = value & (_M64 if wide else _M32)
        elif insn.id == a64.ARM64_INS_MOVK and len(ops) == 2 and dest.reg in registers:
            shift = ops[1].shift.value if ops[1].shift.type else 0
            kept = registers[dest.reg] & ~(0xFFFF << shift)
            registers[dest.reg] = (kept | (ops[1].imm << shift)) & (_M64 if wide else _M32)
        elif insn.id == a64.ARM64_INS_LDR and len(ops) == 2 and ops[1].type == a64.ARM64_OP_IMM:
            literal = _read_literal(data, ops[1].imm, 8 if wide else 4)
            if literal is not None:
                registers[dest.reg] = literal
        else:
            for op in ops:
                if op.type == a64.ARM64_OP_IMM:
                    out.add(op.imm, insn.address)
            if dest.type == a64.ARM64_OP_REG:
                registers.pop(dest.reg, None)
            continue
        value = registers[dest.reg]
        (out.add64 if wide else out.add)(value, insn.address)


def _arm32_operands(
    md: object, data: bytes, start: int, end: int, thumb: bool, out: _Operands
) -> None:
    import capstone.arm as arm

    registers: dict[int, int] = {}
    pc_bias = 4 if thumb else 8
    for insn in md.disasm(data[start:end], start):  # type: ignore[attr-defined]
        if insn.id == 0:
            continue
        ops = insn.operands
        if len(ops) >= 2 and ops[0].type == arm.ARM_OP_REG:
            dest = ops[0].reg
            # Capstone 5 files `movw` under the generic ARM_INS_MOV id; the
            # mnemonic is what is unambiguous.
            if insn.mnemonic.startswith("movw") and ops[1].type == arm.ARM_OP_IMM:
                registers[dest] = ops[1].imm & 0xFFFF
                out.add(registers[dest], insn.address)
                continue
            if insn.id == arm.ARM_INS_MOVT and ops[1].type == arm.ARM_OP_IMM:
                registers[dest] = (registers.get(dest, 0) & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
                out.add(registers[dest], insn.address)
                continue
            if (
                insn.id == arm.ARM_INS_LDR
                and ops[1].type == arm.ARM_OP_MEM
                and ops[1].mem.base == arm.ARM_REG_PC
            ):
                pc = (insn.address + pc_bias) & ~3
                literal = _read_literal(data, pc + ops[1].mem.disp, 4)
                if literal is not None:
                    out.add(literal, insn.address)
                continue
        for op in ops:
            if op.type == arm.ARM_OP_IMM:
                out.add(op.imm, insn.address)
            elif op.type == arm.ARM_OP_MEM and op.mem.disp:
                out.add(op.mem.disp, insn.address)


@cache
def _disassembler(arch: str) -> object:
    import capstone

    modes = {
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        "thumb": (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB),
    }
    md = capstone.Cs(*modes[arch])
    md.detail = True
    md.skipdata = True  # literal pools and padding in .text: step over, keep decoding
    return md


def _operands_of(data: bytes, scope: FunctionScope, arch: _Arch) -> _Operands:
    out = _Operands({}, {})
    end = min(scope.end, scope.start + _MAX_SCOPE_BYTES)
    md = _disassembler(arch.name)
    if arch.name in ("x86", "x64"):
        _x86_operands(md, data[scope.start : end], scope.start, out)
    elif arch.name == "arm64":
        _arm64_operands(md, data, scope.start, end, out)
    else:
        _arm32_operands(md, data, scope.start, end, arch.name == "thumb", out)
    if arch.bits == 32:
        # A 64-bit word on a 32-bit target is two 32-bit operands: count it
        # when both halves occur in this function.
        for rule in operand_rules():
            if rule.width == 64:
                for word in rule.words:
                    lo, hi = word & _M32, word >> 32
                    if lo in out.w32 and hi in out.w32:
                        out.w64.setdefault(word, min(out.w32[lo], out.w32[hi]))
    return out


# --- x86 byte prefilter --------------------------------------------------------


@cache
def _prefilter_patterns() -> tuple[tuple[bytes, int], ...]:
    """`(LE pattern, rule index)` per rule word, plus both halves of 64-bit words."""
    patterns: list[tuple[bytes, int]] = []
    for index, rule in enumerate(operand_rules()):
        for word in rule.words:
            if rule.width == 32:
                patterns.append((word.to_bytes(4, "little"), index))
                for value, low, high in rule.packed:
                    if word in (low, high):
                        patterns.append((value.to_bytes(8, "little"), index))
            else:
                patterns.append((word.to_bytes(8, "little"), index))
                patterns.append(((word & _M32).to_bytes(4, "little"), index))
                patterns.append(((word >> 32).to_bytes(4, "little"), index))
    return tuple(patterns)


@cache
def _prefilter_rules() -> tuple[yara.Rules, dict[str, tuple[bytes, tuple[int, ...]]]]:
    """Every prefilter pattern in one YARA rule (by identifier: pattern, rule indexes).

    One pass over the binary finds them all; a `bytes.find` per pattern was ~425 passes, ~2 s
    on a 5 MB library and most of a PyInstaller bundle's scan (dossier 0024)."""
    by_pattern: dict[bytes, list[int]] = {}
    for pattern, rule_index in _prefilter_patterns():
        by_pattern.setdefault(pattern, []).append(rule_index)
    by_id = {
        f"$p{i}": (pattern, tuple(indexes))
        for i, (pattern, indexes) in enumerate(by_pattern.items())
    }
    strings = "\n".join(
        f"    {sid} = {{ {pattern.hex(' ')} }}" for sid, (pattern, _) in by_id.items()
    )
    source = f"rule prefilter {{\n  strings:\n{strings}\n  condition:\n    any of them\n}}"
    return yara.compile(source=source), by_id


def _candidate_scopes(data: bytes, scopes: tuple[FunctionScope, ...]) -> set[int]:
    """Indexes of scopes whose raw bytes hold a quorum of some rule's words."""
    starts = [s.start for s in scopes]
    counts: dict[tuple[int, int], set[bytes]] = {}
    rules = operand_rules()
    compiled, by_id = _prefilter_rules()
    for match in compiled.match(data=data):
        for string_match in match.strings:
            pattern, rule_indexes = by_id[string_match.identifier]
            for instance in string_match.instances:
                at = instance.offset
                i = bisect.bisect_right(starts, at) - 1
                if i >= 0 and at + len(pattern) <= scopes[i].end:
                    for rule_index in rule_indexes:
                        counts.setdefault((i, rule_index), set()).add(pattern)
    candidates = set()
    for (scope_index, rule_index), seen in counts.items():
        rule = rules[rule_index]
        # A pattern's weight is how many of the rule's words it carries: a
        # 32-bit half of a 64-bit word is half of one, a packed pair is two.
        weight = sum(len(p) * 8 / rule.width for p in seen)
        if weight >= rule.min_distinct:
            candidates.add(scope_index)
    return candidates


# --- Matching ------------------------------------------------------------------


def _match(scope: FunctionScope, operands: _Operands) -> Iterator[InstructionConstantHit]:
    for rule in operand_rules():
        seen = dict(operands.w32 if rule.width == 32 else operands.w64)
        for value, low, high in rule.packed:
            if value in operands.w64:
                seen.setdefault(low, operands.w64[value])
                seen.setdefault(high, operands.w64[value])
        present = rule.words.intersection(seen)
        if len(present) < rule.min_distinct:
            continue
        if any(v in operands.w32 or v in operands.w64 for v in rule.vetoed):
            continue
        yield InstructionConstantHit(
            registry_ref=rule.registry_ref,
            rule=rule.name,
            offset=min(seen[v] for v in present),
            scope_start=scope.start,
            matched=len(present),
            total=len(rule.words),
        )


# A scope too large to decode at once is cut into windows this size, overlapping
# so that a function up to `_WINDOW_OVERLAP` lies whole inside one. Small windows
# also let the x86 prefilter skip the code that holds no rule words.
_WINDOW_BYTES = 32 << 10
_WINDOW_OVERLAP = 16 << 10


def _windowed(scopes: tuple[FunctionScope, ...]) -> tuple[FunctionScope, ...]:
    """Scopes larger than `_MAX_SCOPE_BYTES` cut into overlapping windows.

    Only a whole section, or code no unwind entry covers, is that large: a Go
    binary's `.text` (no `.eh_frame`) is tens of MiB, and decoding just its first
    MiB missed MD5 and SHA-1 past it. Windows keep every byte decoded."""
    out: list[FunctionScope] = []
    step = _WINDOW_BYTES - _WINDOW_OVERLAP
    for scope in scopes:
        if scope.end - scope.start <= _MAX_SCOPE_BYTES:
            out.append(scope)
            continue
        for start in range(scope.start, scope.end - _WINDOW_OVERLAP, step):
            out.append(FunctionScope(start, min(start + _WINDOW_BYTES, scope.end), scope.source))
    return tuple(out)


def scan_instruction_constants(data: bytes) -> tuple[InstructionConstantHit, ...]:
    """Every rule satisfied inside one function of `data`.

    Requires optional `capstone`; check `capstone_available()` first."""
    scopes = _windowed(code_scopes(data))
    if not scopes:
        return ()
    regions = _arch_regions(data)
    region_starts = [r[0] for r in regions]
    x86_candidates = _candidate_scopes(data, scopes)
    hits: list[InstructionConstantHit] = []
    for index, scope in enumerate(scopes):
        r = bisect.bisect_right(region_starts, scope.start) - 1
        if r < 0 or scope.start >= regions[r][1]:
            continue
        for arch in regions[r][2]:
            if arch.name in ("x86", "x64") and index not in x86_candidates:
                continue
            hits.extend(_match(scope, _operands_of(data, scope, arch)))
    return tuple(hits)
