"""N3c tests on hand-encoded instructions (all forms and architectures) and real binaries.

Synthetic objects come from `_elf_builder`; each `.text` is one function
scope, so tests can place words in one function or two.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native import instruction_constants as n3c
from cbom_binary_scanner._internal.native.functions import FunctionScope
from cbom_binary_scanner._internal.native.instruction_constants import (
    scan_instruction_constants,
)
from cbom_binary_scanner._internal.x1 import derivations as d

from ._elf_builder import ElfObject

pytestmark = pytest.mark.skipif(not n3c.capstone_available(), reason="capstone not installed")

_MD5 = [int.from_bytes(d.compute_md5_t_table()[i : i + 4], "little") for i in range(0, 256, 4)]
_SHA512_K = [
    int.from_bytes(d.compute_sha512_round_constants()[i : i + 8], "little")
    for i in range(0, 640, 8)
]
_SHA512_IV = [
    int.from_bytes(d.compute_sha512_initial_hash()[i : i + 8], "little") for i in range(0, 64, 8)
]
_HELDOUT = Path(r"E:\QClairVoyance\_audit_tmp\benchmark\heldout\bin")
_CORPUS = Path(__file__).parent.parent.parent.parent / "corpus" / "build"


def _add_eax(value: int) -> bytes:  # add eax, imm32
    return b"\x05" + (value & 0xFFFFFFFF).to_bytes(4, "little")


def _lea_disp(value: int) -> bytes:  # lea eax, [rdx + rax + disp32]
    return b"\x8d\x84\x02" + (value & 0xFFFFFFFF).to_bytes(4, "little")


def _movabs(value: int) -> bytes:  # movabs rax, imm64
    return b"\x48\xb8" + value.to_bytes(8, "little")


def _object(*functions: bytes, machine: int | None = None) -> bytes:
    obj = ElfObject()
    for code in functions:
        obj.text(code + b"\xc3")
    blob = bytearray(obj.build())
    if machine is not None:
        blob[18:20] = machine.to_bytes(2, "little")  # e_machine
    return bytes(blob)


def _refs(data: bytes) -> set[str]:
    return {h.registry_ref for h in scan_instruction_constants(data)}


def test_md5_from_immediates_and_from_displacements() -> None:
    """MD5 is found from immediates and from displacements."""
    assert _refs(_object(b"".join(_add_eax(w) for w in _MD5[:12]))) == {"md5"}
    assert _refs(_object(b"".join(_lea_disp(w) for w in _MD5[:12]))) == {"md5"}


def test_below_the_quorum_nothing_is_named() -> None:
    assert _refs(_object(b"".join(_add_eax(w) for w in _MD5[:11]))) == set()


def test_words_split_across_two_functions_do_not_add_up() -> None:
    half_a = b"".join(_add_eax(w) for w in _MD5[:6])
    half_b = b"".join(_add_eax(w) for w in _MD5[6:12])
    assert _refs(_object(half_a, half_b)) == set()


def test_sha512_round_constants_from_movabs() -> None:
    assert _refs(_object(b"".join(_movabs(k) for k in _SHA512_K[:16]))) == {"sha-512"}


_SIGMA = d.compute_salsa20_constant_words(d.SALSA20_SIGMA)


def test_the_salsa20_family_constant_as_four_immediates() -> None:
    assert _refs(_object(b"".join(_add_eax(w) for w in _SIGMA))) == {"salsa20-family"}


def test_the_salsa20_family_constant_as_two_packed_immediates() -> None:
    """The Salsa20 constant as two `movabs` immediates (gccgo -Os ChaCha20)."""
    packed = (_SIGMA[0] | _SIGMA[1] << 32, _SIGMA[2] | _SIGMA[3] << 32)
    assert _refs(_object(b"".join(_movabs(v) for v in packed))) == {"salsa20-family"}


def test_three_salsa20_words_are_not_enough() -> None:
    """Each word alone is four ASCII letters; only all four are the constant."""
    assert _refs(_object(b"".join(_add_eax(w) for w in _SIGMA[:3]))) == set()


def test_sha512_initial_value_names_nothing_and_never_reads_as_sha256() -> None:
    """SHA-512's IV names nothing (shared with BLAKE2b) and never reads as SHA-256."""
    assert _refs(_object(b"".join(_movabs(w) for w in _SHA512_IV))) == set()


def test_ripemd160_right_line_vetoes_sha1() -> None:
    sha1_k = d.compute_sha1_round_constants()
    _, right = d.compute_ripemd160_round_constants()
    sha1_only = b"".join(_add_eax(w) for w in sha1_k)
    both = sha1_only + b"".join(_add_eax(w) for w in right if w) + _add_eax(0xA953FD4E)
    assert _refs(_object(sha1_only)) == {"sha-1"}
    assert _refs(_object(both)) == {"ripemd-160"}


def test_x86_prefilter_skips_functions_without_candidate_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decoded: list[int] = []
    real = n3c._operands_of

    def spy(data: bytes, scope: FunctionScope, arch: object) -> n3c._Operands:
        decoded.append(scope.start)
        return real(data, scope, arch)  # type: ignore[arg-type]

    monkeypatch.setattr(n3c, "_operands_of", spy)
    plain = b"\x90" * 64
    assert _refs(_object(plain, b"".join(_add_eax(w) for w in _MD5[:12]))) == {"md5"}
    assert len(decoded) == 1  # only the function holding the words was decoded


def _a64_movz(rd: int, imm: int, hw: int, wide: bool) -> bytes:
    base = 0xD2800000 if wide else 0x52800000
    return (base | hw << 21 | imm << 5 | rd).to_bytes(4, "little")


def _a64_movk(rd: int, imm: int, hw: int, wide: bool) -> bytes:
    base = 0xF2800000 if wide else 0x72800000
    return (base | hw << 21 | imm << 5 | rd).to_bytes(4, "little")


def test_aarch64_movz_movk_sequences_are_reassembled() -> None:
    """AArch64 `MOVZ`/`MOVK` pairs are reassembled into 32-bit constants."""
    code = b"".join(
        _a64_movz(1, w & 0xFFFF, 0, False) + _a64_movk(1, w >> 16, 1, False) for w in _MD5[:12]
    )
    sha512 = b"".join(
        _a64_movz(2, k & 0xFFFF, 0, True)
        + b"".join(_a64_movk(2, (k >> (16 * h)) & 0xFFFF, h, True) for h in (1, 2, 3))
        for k in _SHA512_K[:16]
    )
    assert _refs(_object(code, machine=183)) == {"md5"}
    assert _refs(_object(sha512, machine=183)) == {"sha-512"}


def test_arm32_movw_movt_pairs_are_reassembled() -> None:
    def movw(rd: int, imm: int) -> bytes:
        return (0xE3000000 | (imm >> 12) << 16 | rd << 12 | imm & 0xFFF).to_bytes(4, "little")

    def movt(rd: int, imm: int) -> bytes:
        return (0xE3400000 | (imm >> 12) << 16 | rd << 12 | imm & 0xFFF).to_bytes(4, "little")

    code = b"".join(movw(3, w & 0xFFFF) + movt(3, w >> 16) for w in _MD5[:12])
    assert _refs(_object(code + b"\x1e\xff\x2f\xe1", machine=40)) == {"md5"}


def test_malformed_and_unsupported_inputs_yield_nothing() -> None:
    assert scan_instruction_constants(b"") == ()
    assert scan_instruction_constants(b"\x7fELF" + b"\x00" * 60) == ()
    assert _refs(_object(b"".join(_add_eax(w) for w in _MD5[:12]), machine=8)) == set()  # MIPS


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("bcon_md5_O0", {"md5"}),
        ("bcon_md5_O2", {"md5"}),
        ("oss_md5_O2", {"md5"}),
        ("bcon_sha1_O0", {"sha-1"}),
        ("neg_tables_O2", set()),
        ("sys_bash", set()),
        ("sys_ls", set()),
    ],
)
def test_real_stripped_executables(name: str, expected: set[str]) -> None:
    """Held-out stripped executables (docs/research/0006): MD5/SHA-1 found that N3 missed."""
    path = _HELDOUT / name
    if not path.exists():
        pytest.skip(f"held-out binary {name} not present")
    assert _refs(path.read_bytes()) == expected


def test_real_stripped_openssl_archive() -> None:
    path = _CORPUS / "openssl" / "gcc-O2" / "libcrypto.stripped.a"
    if not path.exists():
        pytest.skip("corpus not built")
    assert {"md5", "sha-1", "ripemd-160"} <= _refs(path.read_bytes())


def test_pipeline_emits_n3c_evidence_and_flags_a_missing_disassembler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import cbom_binary_scanner
    from cbom_binary_scanner._internal import pipeline
    from cbom_binary_scanner._internal.evidence import CoverageFlag, hypothesis_name

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "md5.o"
        path.write_bytes(_object(b"".join(_lea_disp(w) for w in _MD5)))

        def scan() -> cbom_binary_scanner.ScanResult:
            return cbom_binary_scanner.scan(
                path, logger=logging.getLogger("t"), temp_dir_factory=tempfile.TemporaryDirectory
            )

        result = scan()
        n3c_hits = [
            e for e in result.evidence if e.producer_tier.value == "n3c_instruction_constants"
        ]
        assert [hypothesis_name(e.hypothesis) for e in n3c_hits] == ["md5"]
        assert n3c_hits[0].detection_method == "insn-constants:md5-sine-table:64/64"

        monkeypatch.setattr(pipeline, "capstone_available", lambda: False)
        flags = {c.flag for c in scan().coverage}
        assert CoverageFlag.DISASM_LIB_MISSING in flags
