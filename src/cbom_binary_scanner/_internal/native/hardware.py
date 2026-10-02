"""Hardware cryptographic instruction detection (architecture doc §7, Tier
N2): a strong signal that constant-scanning tools are completely blind to,
because hardware-accelerated code contains no lookup tables at all.

This is byte-pattern opcode matching, not disassembly — a real AES-NI
instruction can only appear where the compiler actually emitted one, but in
principle the same byte sequence could coincide with unrelated data. That
risk is accepted the same way YARA constant matching accepts it (N3);
corroboration with other evidence is the correlator's job (Phase 6), not
this module's.

Encodings sourced from the Intel/AMD SDM (AES-NI, PCLMULQDQ, SHA extensions)
and the Arm Architecture Reference Manual (ARMv8 Cryptography Extension).

**Both legacy SSE and VEX-encoded (AVX) forms are matched.** This was not
initially obvious: `gcc -maes` on an AVX-capable target (this project's own
Phase 0 corpus is built with AVX2/AVX512 enabled — see the libsodium
configure log) emits the *VEX-encoded* form (`vaeskeygenassist`, a 3-byte
`C4` prefix) rather than the legacy `66 0F 3A` encoding, confirmed by
disassembling the real corpus artifact
(`corpus/build/libsodium/gcc-O2/libsodium.a`) — a legacy-only matcher missed
every hit against real compiled code. See `tests/_internal/native/
test_hardware.py` for the real-fixture regression test this gap produced.
"""

from __future__ import annotations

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

# ARMv8 Cryptography Extension (Arm ARM): AESE/AESD/AESMC/AESIMC are
# 4-byte little-endian encodings with a fixed high halfword.
_ARM_AES_INSTRUCTIONS = (
    b"\x00\x43\xb0\x4e",  # AESE  Vd.16B, Vn.16B (Vd=Vn=0 encoding)
    b"\x00\x47\xb0\x4e",  # AESD
    b"\x00\x4b\xb0\x4e",  # AESMC
    b"\x00\x4f\xb0\x4e",  # AESIMC
)


@dataclass(frozen=True)
class HardwareCryptoHint:
    aes_ni: bool = False
    pclmulqdq: bool = False
    sha_extensions: bool = False
    arm_crypto_extension: bool = False

    @property
    def any_detected(self) -> bool:
        return self.aes_ni or self.pclmulqdq or self.sha_extensions or self.arm_crypto_extension


def _count_legacy_opcode(data: bytes, prefix: bytes, opcodes: frozenset[int], limit: int) -> int:
    hits = start = 0
    while hits < limit:
        idx = data.find(prefix, start)
        if idx == -1:
            break
        next_byte_idx = idx + len(prefix)
        if next_byte_idx < len(data) and data[next_byte_idx] in opcodes:
            hits += 1
        start = idx + 1
    return hits


def _count_vex_opcode(data: bytes, opcode_map: int, opcodes: frozenset[int], limit: int) -> int:
    hits = start = 0
    while hits < limit:
        idx = data.find(bytes([_VEX3_PREFIX]), start)
        if idx == -1 or idx + 4 > len(data):
            break
        byte1, byte2, opcode = data[idx + 1], data[idx + 2], data[idx + 3]
        if (byte1 & 0b00011111) == opcode_map and (byte2 & 0b11) == _PP_66 and opcode in opcodes:
            hits += 1
        start = idx + 1
    return hits


def _count_fixed(data: bytes, needle: bytes, limit: int) -> int:
    hits = start = 0
    while hits < limit:
        idx = data.find(needle, start)
        if idx == -1:
            break
        hits += 1
        start = idx + 1
    return hits


def detect_hardware_crypto(data: bytes, *, min_x86_hits: int = 1) -> HardwareCryptoHint:
    """Which instruction families appear in ``data``.

    ``min_x86_hits`` is how many matching instructions of a family it takes
    to report it. One is right for a hand-built fixture; the pipeline asks for
    more, because the x86 patterns are short (3-4 bytes, with masked fields)
    and coincide with ordinary bytes roughly once per 2-6 MiB, while any real
    implementation issues one instruction per round — AES-128 alone is ten.
    The Arm patterns are fixed 32-bit words, rare enough by chance that one
    hit stays a hit.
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
        arm_crypto_extension=any(instr in data for instr in _ARM_AES_INSTRUCTIONS),
    )
