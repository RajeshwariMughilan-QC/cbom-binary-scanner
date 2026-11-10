"""Hardware crypto instruction detection (architecture doc §7, tier N2).

Hardware-accelerated code has no lookup tables, so constant scanning misses it.

This is opcode byte matching, not disassembly: data can match by chance;
the correlator handles corroboration.

Encodings from the Intel/AMD SDM (AES-NI, PCLMULQDQ, SHA) and the Arm ARM
(ARMv8 Crypto Extension). Both legacy SSE and VEX (AVX) forms are matched:
`gcc -maes` with AVX emits VEX (`C4` prefix), seen in
`corpus/build/libsodium/gcc-O2/libsodium.a` (test: `tests/_internal/native/test_hardware.py`).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

# --- Legacy (non-VEX) encodings ---------------------------------------

# AES-NI (Intel SDM Vol. 2A): AESENC/AESENCLAST/AESDEC/AESDECLAST share the
# mandatory prefix 66 0F 38, distinguished by the following opcode byte.
_AESNI_LEGACY_PREFIX = b"\x66\x0f\x38"
_AESNI_OPCODES = frozenset({0xDC, 0xDD, 0xDE, 0xDF})
_AESKEYGENASSIST_LEGACY = b"\x66\x0f\x3a\xdf"
_PCLMULQDQ_LEGACY = b"\x66\x0f\x3a\x44"

# Intel SHA Extensions (SDM Vol. 2A): mandatory prefix 0F 38. No VEX-encoded
# form is defined for these — legacy-only matching is complete, not a gap.
_SHA256_PREFIX = b"\x0f\x38"
_SHA256_OPCODES = frozenset({0xCB, 0xCC, 0xCD})  # SHA256RNDS2 / SHA256MSG1 / SHA256MSG2

# --- VEX-encoded (AVX) forms -------------------------------------------
# 3-byte VEX prefix (0xC4 [RXB.mmmmm] [W.vvvv.L.pp] <opcode> <modrm>...).
# mmmmm selects the opcode map (0F38=2, 0F3A=3); pp's low 2 bits select the
# implied mandatory prefix (01=66). R/X/B and W/vvvv/L vary with the actual
# registers used, so only the map and pp fields are fixed-value here.
_VEX3_PREFIX = 0xC4
_MAP_0F38 = 0b00010
_MAP_0F3A = 0b00011
_PP_66 = 0b01

# ARMv8 Cryptography Extension (Arm ARM, AArch64 "Cryptographic AES"): AESE / AESD /
# AESMC / AESIMC are 32-bit words 0x4E28_4800 / 5800 / 6800 / 7800 with Rn in bits 5-9 and
# Rd in bits 0-4. As little-endian bytes: any low byte, then 0x48-0x4B / 0x58-0x5B /
# 0x68-0x6B / 0x78-0x7B (Rn's top bits), 0x28, 0x4E. Matched at 4-byte-aligned offsets only
# (A64 instructions are aligned). Checked against Go's arm64 crypto/aes (2026-11-10: 719
# instructions in one binary); the constants used before (`00 43 b0 4e` ...) were not these
# encodings and matched no real AES code.
_ARM_AES = re.compile(
    rb"(?=[\x00-\xff][\x48-\x4b\x58-\x5b\x68-\x6b\x78-\x7b]\x28\x4e)",
    re.DOTALL,
)
# A real routine issues many: one AES-128 block is 10 AESE + 9 AESMC in ~80 bytes, while a
# chance match of the 22 fixed bits is about one per MiB of non-Arm code. A detection needs
# this many within `_CLUSTER_SPAN` bytes.
_MIN_ARM_CLUSTER = 8


@dataclass(frozen=True)
class HardwareCryptoHint:
    aes_ni: bool = False
    pclmulqdq: bool = False
    sha_extensions: bool = False
    arm_crypto_extension: bool = False

    @property
    def any_detected(self) -> bool:
        return self.aes_ni or self.pclmulqdq or self.sha_extensions or self.arm_crypto_extension


def _legacy_positions(data: bytes, prefix: bytes, opcodes: frozenset[int], limit: int) -> list[int]:
    hits: list[int] = []
    start = 0
    while len(hits) < limit:
        idx = data.find(prefix, start)
        if idx == -1:
            break
        next_byte_idx = idx + len(prefix)
        if next_byte_idx < len(data) and data[next_byte_idx] in opcodes:
            hits.append(idx)
        start = idx + 1
    return hits


def _vex_positions(data: bytes, opcode_map: int, opcodes: frozenset[int], limit: int) -> list[int]:
    hits: list[int] = []
    start = 0
    while len(hits) < limit:
        idx = data.find(bytes([_VEX3_PREFIX]), start)
        if idx == -1 or idx + 4 > len(data):
            break
        byte1, byte2, opcode = data[idx + 1], data[idx + 2], data[idx + 3]
        if (byte1 & 0b00011111) == opcode_map and (byte2 & 0b11) == _PP_66 and opcode in opcodes:
            hits.append(idx)
        start = idx + 1
    return hits


def _fixed_positions(data: bytes, needle: bytes, limit: int) -> list[int]:
    hits: list[int] = []
    start = 0
    while len(hits) < limit:
        idx = data.find(needle, start)
        if idx == -1:
            break
        hits.append(idx)
        start = idx + 1
    return hits


def _arm_aes_positions(data: bytes, limit: int) -> list[int]:
    """Offsets of AESE / AESD / AESMC / AESIMC words at 4-byte-aligned positions."""
    hits: list[int] = []
    for m in _ARM_AES.finditer(data):
        if m.start() % 4 == 0:
            hits.append(m.start())
            if len(hits) >= limit:
                break
    return hits


def _densest_cluster(positions: list[int]) -> int:
    """How many of the sorted `positions` fall within one `_CLUSTER_SPAN` window."""
    best, lo = 0, 0
    for hi, position in enumerate(positions):
        while positions[lo] < position - _CLUSTER_SPAN:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


def _count_legacy_opcode(data: bytes, prefix: bytes, opcodes: frozenset[int], limit: int) -> int:
    return len(_legacy_positions(data, prefix, opcodes, limit))


def _count_vex_opcode(data: bytes, opcode_map: int, opcodes: frozenset[int], limit: int) -> int:
    return len(_vex_positions(data, opcode_map, opcodes, limit))


def _count_fixed(data: bytes, needle: bytes, limit: int) -> int:
    return len(_fixed_positions(data, needle, limit))


# Every match position of one instruction family -- the same patterns
# `detect_hardware_crypto` counts, keyed by the name its detection method uses.
def _family_positions(data: bytes, family: str, limit: int) -> list[int]:
    if family == "aes-ni":
        return [
            *_legacy_positions(data, _AESNI_LEGACY_PREFIX, _AESNI_OPCODES, limit),
            *_fixed_positions(data, _AESKEYGENASSIST_LEGACY, limit),
            *_vex_positions(data, _MAP_0F38, _AESNI_OPCODES, limit),
            *_vex_positions(data, _MAP_0F3A, frozenset({0xDF}), limit),
        ]
    if family == "pclmulqdq":
        return [
            *_fixed_positions(data, _PCLMULQDQ_LEGACY, limit),
            *_vex_positions(data, _MAP_0F3A, frozenset({0x44}), limit),
        ]
    if family == "sha-ext":
        return _legacy_positions(data, _SHA256_PREFIX, _SHA256_OPCODES, limit)
    if family == "armv8-crypto":
        return _arm_aes_positions(data, limit)
    return []


# How far apart two matches may be and still count as one routine's.
# An unrolled AES-128 block is ten AESENC within ~100 bytes; a coincidental
# byte match has no neighbours at this distance.
_CLUSTER_SPAN = 256
_POSITION_LIMIT = 4096


def densest_instruction_offset(regions: Iterable[tuple[int, bytes]], family: str) -> int | None:
    """File offset of the match with the most neighbours within `_CLUSTER_SPAN` bytes.

    `regions` are `(file offset, bytes)` per executable section. Short x86
    patterns occur by chance; the densest cluster is the real routine.
    """
    best: tuple[int, int] | None = None  # (neighbours, offset)
    for base, region in regions:
        positions = sorted(_family_positions(region, family, _POSITION_LIMIT))
        lo = 0
        for hi, position in enumerate(positions):
            while positions[lo] < position - _CLUSTER_SPAN:
                lo += 1
            # neighbours on the left only: the window ends at this match, so
            # the cluster's last instruction is reported -- inside the routine.
            if best is None or hi - lo > best[0]:
                best = (hi - lo, base + position)
    return None if best is None else best[1]


def detect_hardware_crypto(data: bytes, *, min_x86_hits: int = 1) -> HardwareCryptoHint:
    """Instruction families found in `data`.

    `min_x86_hits` is how many matches a family needs. x86 patterns are short and
    occur by chance about every 2-6 MiB, while AES-128 alone issues ten.
    Arm needs a cluster of `_MIN_ARM_CLUSTER` aligned AES instructions: one 22-bit match is
    chance.
    """
    n = min_x86_hits
    aes_hits = _count_legacy_opcode(data, _AESNI_LEGACY_PREFIX, _AESNI_OPCODES, n)
    aes_hits += _count_fixed(data, _AESKEYGENASSIST_LEGACY, n - aes_hits)
    aes_hits += _count_vex_opcode(data, _MAP_0F38, _AESNI_OPCODES, n - aes_hits)
    aes_hits += _count_vex_opcode(data, _MAP_0F3A, frozenset({0xDF}), n - aes_hits)
    clmul_hits = _count_fixed(data, _PCLMULQDQ_LEGACY, n)
    clmul_hits += _count_vex_opcode(data, _MAP_0F3A, frozenset({0x44}), n - clmul_hits)
    return HardwareCryptoHint(
        aes_ni=aes_hits >= n,
        pclmulqdq=clmul_hits >= n,
        sha_extensions=_count_legacy_opcode(data, _SHA256_PREFIX, _SHA256_OPCODES, n) >= n,
        arm_crypto_extension=_densest_cluster(_arm_aes_positions(data, _POSITION_LIMIT))
        >= _MIN_ARM_CLUSTER,
    )
