"""N3c — algorithms identified from constants carried *in instructions*.

N3 (`constants.py`) finds a constant only as one contiguous byte table. A
compiler rarely leaves a hash's initial values or round constants that way: it
emits them as instruction operands, one word per instruction. Measured on the
corpus, MD5's 64-word sine table occurs contiguously in 0 of 52 stripped
archives while every one of its words is present in the code — so stripped MD5,
SHA-1, SHA-224/384/512-t, RIPEMD-160, SipHash and Poly1305 were invisible. See
docs/research/0006-instruction-constant-identification.md for the prior art
(capa's function-scoped `number:`/`offset:` rules, findcrypt's YARA) this
follows, and where it deliberately goes further.

How it works:

- **Operand values, decoded.** Capstone disassembles each function and every
  immediate *and* memory displacement is collected — compilers fold MD5's
  additive constants into `lea r, [r + r + disp32]`, a displacement (capa's
  `offset:` feature). On Arm, where a 32-bit constant is never contiguous
  bytes, `MOVZ/MOVK/MOVN` (AArch64) and `MOVW/MOVT` (Arm32) are reassembled per
  register and PC-relative literal-pool loads are read from the pool.
- **Function scope.** Rules are evaluated per function (`functions.py`: unwind
  tables, falling back to one scope per executable section), as capa's are, so
  constants scattered across unrelated code never add up to a match.
- **Width-exact values.** A 32-bit rule matches only operands that are 32-bit
  quantities; a 64-bit rule only genuinely 64-bit ones. Otherwise SHA-512's
  initial value, whose high halves *are* SHA-256's initial value, would report
  SHA-256 on every SHA-512 build. On 32-bit targets a 64-bit word counts when
  both of its halves occur in the same function.
- **Distinguishing words only.** Each rule is built from constants one
  algorithm alone uses; shared ones (the MD-family initial values, SHA-512's
  and BLAKE2b's identical initial values, SHA-256's and BLAKE2s's) name nothing
  here.
- **An exact prefilter on x86.** An x86 operand value is stored little-endian
  inside the instruction, so a function whose bytes do not contain enough of a
  rule's words cannot match and is never disassembled. Arm is always decoded.
"""

from __future__ import annotations

import bisect
import importlib.util
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache

from cbom_binary_scanner._internal.native.ar_archive import is_archive
from cbom_binary_scanner._internal.native.functions import FunctionScope, function_scopes
from cbom_binary_scanner._internal.x1 import derivations as d

_M32 = 0xFFFFFFFF
_M64 = (1 << 64) - 1
# A function is decoded at most this far. Real hash compression functions are
# a few KiB even fully unrolled; this bounds a hostile "one giant function".
_MAX_SCOPE_BYTES = 1 << 20


@dataclass(frozen=True)
class OperandRule:
    """`registry_ref` is named when at least `min_distinct` of `words` occur as
    operand values inside one function and none of `vetoed` do."""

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
    """Thresholds are quorums, not exact counts: a real implementation carries
    every word, but one split across helper functions, or with a word folded
    into a different operand form, still carries most of them."""
    _, ripemd_right = d.compute_ripemd160_round_constants()
    ripemd_exclusive = frozenset(w for w in ripemd_right if w) | {0xA953FD4E}
    poly_halves, poly_limbs = d.compute_poly1305_clamp_words()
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


def _arch_of(image: bytes) -> tuple[_Arch, ...]:
    """Every decoding mode worth trying for one image; empty when unsupported.
    Arm32 ELF code may be Arm or Thumb and a stripped file does not say which,
    so both are decoded — a rule's quorum is what a misdecoded stream would
    have to satisfy by chance."""
    try:
        if image[:4] == b"\x7fELF" and len(image) >= 20:
            endian = "<" if image[5] == 1 else ">"
            (machine,) = struct.unpack_from(endian + "H", image, 18)
            if image[5] != 1:
                return ()  # big-endian targets: no decoder wired yet
            found = _ELF_MACHINES.get(machine)
            if found is None:
                return ()
            if found[0] == "arm":
                return (_Arch("arm", 32), _Arch("thumb", 32))
            return (_Arch(*found),)
        if image[:2] == b"MZ" and len(image) >= 0x40:
            (pe_offset,) = struct.unpack_from("<I", image, 0x3C)
            if image[pe_offset : pe_offset + 4] != b"PE\x00\x00":
                return ()
            (machine,) = struct.unpack_from("<H", image, pe_offset + 4)
            found = _PE_MACHINES.get(machine)
            return (_Arch(*found),) if found else ()
        if image[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") and len(image) >= 8:
            (cpu,) = struct.unpack_from("<I", image, 4)
            found = _MACHO_CPUS.get(cpu)
            return (_Arch(*found),) if found else ()
    except struct.error:
        return ()
    return ()


def _arch_regions(data: bytes) -> list[tuple[int, int, tuple[_Arch, ...]]]:
    """`(start, end, modes)` over `data`: one region, or one per archive member,
    since a static library's members each carry their own ELF header."""
    if not is_archive(data):
        return [(0, len(data), _arch_of(data))]
    regions = []
    cursor = 8
    while cursor + 60 <= len(data):
        raw_size = data[cursor + 48 : cursor + 58].decode("ascii", "replace").strip()
        if not raw_size.isdigit():
            break
        size = int(raw_size)
        body = cursor + 60
        regions.append((body, body + size, _arch_of(data[body : body + size])))
        cursor = body + size + (size % 2)
    return regions


# --- Operand extraction --------------------------------------------------------


@dataclass
class _Operands:
    """Operand values seen in one function, by width, with where each first
    appeared."""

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
    """(little-endian pattern, rule index) for every rule word. A 64-bit word
    also contributes its two halves, which is how a 32-bit build carries it."""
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


def _candidate_scopes(data: bytes, scopes: tuple[FunctionScope, ...]) -> set[int]:
    """Indices of scopes holding, as raw bytes, at least a quorum of some
    rule's words (counting a 64-bit word once either way it is carried)."""
    starts = [s.start for s in scopes]
    counts: dict[tuple[int, int], set[bytes]] = {}
    rules = operand_rules()
    for pattern, rule_index in _prefilter_patterns():
        at = data.find(pattern)
        while at != -1:
            i = bisect.bisect_right(starts, at) - 1
            if i >= 0 and at + len(pattern) <= scopes[i].end:
                counts.setdefault((i, rule_index), set()).add(pattern)
            at = data.find(pattern, at + 1)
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


def scan_instruction_constants(data: bytes) -> tuple[InstructionConstantHit, ...]:
    """Every rule satisfied inside one function of `data`. Requires the
    optional `capstone` dependency — check `capstone_available()` first."""
    scopes = function_scopes(data)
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
