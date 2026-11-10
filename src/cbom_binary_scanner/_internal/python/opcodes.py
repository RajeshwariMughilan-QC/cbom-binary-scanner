"""Per-version opcode tables, from the generated CPython data (dossier 0024, section 3.1)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from cbom_binary_scanner._internal.python.errors import UnsupportedPythonVersion
from cbom_binary_scanner._internal.python.tables_generated import (
    EXTENDED_ARG,
    HAVE_ARGUMENT,
    OPCODES,
    SPECIALIZED,
)

Version = tuple[int, int]


@dataclass(frozen=True)
class OpcodeTable:
    version: Version
    have_argument: int
    extended_arg: int
    names: dict[int, str]  # base and specialised instructions
    numbers: dict[str, int]  # base instructions only
    kinds: dict[int, str]  # c const, n name, j/a relative/absolute jump, l local, f free, x arg
    caches: dict[int, int]  # inline cache code units after the instruction (3.11+)
    deopt: dict[int, int]  # specialised -> base (3.11+)

    @property
    def wordcode(self) -> bool:
        """3.6+: every instruction is two bytes (EXTENDED_ARG for larger arguments)."""
        return self.version >= (3, 6)

    def base(self, opcode: int) -> int:
        return self.deopt.get(opcode, opcode)

    def has_arg(self, opcode: int) -> bool:
        """Whether the instruction reads its argument byte: `HAS_ARG_FLAG` from 3.13 (as `dis`
        decides), `opcode >= HAVE_ARGUMENT` before."""
        base = self.base(opcode)
        if self.version >= (3, 13):
            return "x" in self.kinds.get(base, "")
        return base >= self.have_argument

    def has_kind(self, opcode: int, kind: str) -> bool:
        return kind in self.kinds.get(self.base(opcode), "")


@cache
def opcode_table(version: Version) -> OpcodeTable:
    if version not in OPCODES:
        raise UnsupportedPythonVersion(f"no opcode table for Python {version}", version)
    base = OPCODES[version]
    names = {num: name for name, (num, _, _) in base.items()}
    numbers = {name: num for name, (num, _, _) in base.items()}
    kinds = {num: kind for _, (num, kind, _) in base.items() if kind}
    caches = {num: size for _, (num, _, size) in base.items() if size}
    deopt: dict[int, int] = {}
    for name, (num, base_name) in SPECIALIZED.get(version, {}).items():
        names.setdefault(num, name)
        deopt[num] = numbers[base_name]
        if numbers[base_name] in caches:
            caches[num] = caches[numbers[base_name]]
    return OpcodeTable(
        version=version,
        have_argument=HAVE_ARGUMENT[version],
        extended_arg=EXTENDED_ARG[version],
        names=names,
        numbers=numbers,
        kinds=kinds,
        caches=caches,
        deopt=deopt,
    )
