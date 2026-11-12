"""Decoders for the libsodium and libargon2 rules (dossier 0026).

The libsodium decoders are written `name:family` (`sodium_limit:libsodium-so23`; `:any` -- what
every release agrees on), because a limit *function* returns the running library's number. The
Argon2 decoders take no family: one ABI since 2016.

scrypt through libsodium takes (opslimit, memlimit), not scrypt's own (N, r, p): the library
picks those with `pickparams()` (`crypto_pwhash/scryptsalsa208sha256/pwhash_scryptsalsa208sha256.c`,
the same at every 1.0.x tag -- the generator checks). `_pickparams` follows it line by line.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from cbom_binary_scanner._internal.params import sodium_tables
from cbom_binary_scanner._internal.params.decode import Decoded, Value, _ints, mem_field
from cbom_binary_scanner._internal.params.rules import RuleSet

Decoder = Callable[[Sequence[Value], RuleSet], list[Decoded]]


def _function(name: str) -> str:
    """`crypto_pwhash_opslimit_interactive@LIBSODIUM` / Mach-O `_crypto_...` -> the C name."""
    name = name.split("@", 1)[0]
    return name[1:] if name.startswith("_crypto_") else name


def _numbers(values: Sequence[Value], family: str) -> list[int]:
    """Positive numbers: constants, and limit functions' results under the family's table."""
    limits: dict[str, int] = sodium_tables.table(family).get("limits", {})
    out = [n for n in _ints(values) if n > 0]
    for value in values:
        fn = value.get("fn")
        if isinstance(fn, str) and _function(fn) in limits:
            out.append(limits[_function(fn)])
    return out


def _pairs(values: Sequence[Value], family: str) -> list[tuple[int, int]]:
    """(this argument, the `with_arg` argument) for every combination of their values."""
    own = _numbers([v for v in values if "with" not in v], family)
    other = _numbers([v["with"] for v in values if isinstance(v.get("with"), dict)], family)  # type: ignore[misc]
    return [(a, b) for a in dict.fromkeys(own) for b in dict.fromkeys(other)]


def _pickparams(opslimit: int, memlimit: int) -> tuple[int, int, int]:
    """libsodium's `pickparams`: (N, r, p) for an opslimit / memlimit pair."""
    opslimit = max(opslimit, 32768)
    r = 8
    if opslimit < memlimit // 32:
        p = 1
        max_n = opslimit // (r * 4)
        n_log2 = _log2_above(max_n // 2)
    else:
        max_n = memlimit // (r * 128)
        n_log2 = _log2_above(max_n // 2)
        max_rp = min((opslimit // 4) // (1 << n_log2), 0x3FFFFFFF)
        p = max_rp // r
    return 1 << n_log2, r, p


def _log2_above(limit: int) -> int:
    """The first N_log2 in 1..63 with 2**N_log2 > limit (the C loop stops at 63)."""
    n_log2 = 1
    while n_log2 < 63 and (1 << n_log2) <= limit:
        n_log2 += 1
    return n_log2


def _family_decoder(
    make: Callable[[Sequence[Value], str], list[Decoded]],
) -> Callable[[str], Decoder]:
    def bind(family: str) -> Decoder:
        def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
            return make(values, family)

        return decode

    return bind


def _limit(values: Sequence[Value], family: str) -> list[Decoded]:
    return list(_numbers(values, family))


def _pwhash_alg(values: Sequence[Value], family: str) -> list[Decoded]:
    algs: dict[str, str] = sodium_tables.shared("pwhash_algs")
    return [algs[str(n)] for n in _numbers(values, family) if str(n) in algs]


def _scrypt(part: int) -> Callable[[Sequence[Value], str], list[Decoded]]:
    def make(values: Sequence[Value], family: str) -> list[Decoded]:
        out: list[Decoded] = []
        for ops, mem in _pairs(values, family):
            n, r, p = _pickparams(ops, mem)
            out.append((n, p, 128 * n * r)[part])
        return out

    return make


_FAMILY_DECODERS: dict[str, Callable[[str], Decoder]] = {
    "sodium_limit": _family_decoder(_limit),
    "sodium_pwhash_alg": _family_decoder(_pwhash_alg),
    "sodium_scrypt_n": _family_decoder(_scrypt(0)),
    "sodium_scrypt_p": _family_decoder(_scrypt(1)),
    "sodium_scrypt_memory": _family_decoder(_scrypt(2)),
}


# --- libargon2 ---------------------------------------------------------------------------------


def _named(key: str) -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        names: dict[str, str] = sodium_tables.shared(key)
        return [names[str(n)] for n in _ints(values) if str(n) in names]

    return decode


def _scrypt_memory(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """scrypt's own N with r (`with_arg`): the 128 * N * r bytes it allocates."""
    ns = [n for n in _ints([v for v in values if "with" not in v]) if n > 1]
    rs = [r for r in _ints([v["with"] for v in values if isinstance(v.get("with"), dict)]) if r > 0]  # type: ignore[misc]
    return [128 * n * r for n in dict.fromkeys(ns) for r in dict.fromkeys(rs)]


def _context(values: Sequence[Value]) -> list[dict[str, int]]:
    """Each `argon2_context` the caller filled on the stack, when every field read is written
    with one constant and the values pass Argon2's own validity checks (`validate_inputs`):
    t_cost >= 1, 1 <= lanes < 2^24, m_cost >= 8 * lanes, version 0x10 or 0x13."""
    layouts: dict[str, dict[str, list[int]]] = sodium_tables.shared("argon2_context")
    out = []
    for value in values:
        layout = layouts.get(str(value.get("ptr")))
        if layout is None:
            continue
        fields = {}
        for name, (offset, size) in layout.items():
            found = mem_field([value], offset, size)
            if found:
                fields[name] = found[0]
        t, m, lanes = fields.get("t_cost", 0), fields.get("m_cost", 0), fields.get("lanes", 0)
        version = fields.get("version", 0x13)
        if t >= 1 and 1 <= lanes < (1 << 24) and m >= 8 * lanes and version in (0x10, 0x13):
            out.append(fields)
    return out


def _context_field(name: str, scale: int = 1, table: str = "") -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        names: dict[str, str] = sodium_tables.shared(table) if table else {}
        out: list[Decoded] = []
        for fields in _context(values):
            if name not in fields or fields[name] <= 0:
                continue
            number = fields[name]
            if table:
                if str(number) in names:
                    out.append(names[str(number)])
            else:
                out.append(number * scale)
        return out

    return decode


ARGON2_DECODERS: dict[str, Decoder] = {
    "argon2_type": _named("argon2_types"),
    "argon2_version": _named("argon2_versions"),
    "scrypt_memory": _scrypt_memory,
    "argon2_ctx_t_cost": _context_field("t_cost"),
    "argon2_ctx_memory": _context_field("m_cost", 1024),
    "argon2_ctx_lanes": _context_field("lanes"),
    "argon2_ctx_version": _context_field("version", table="argon2_versions"),
    "argon2_ctx_outlen": _context_field("outlen"),
    "argon2_ctx_saltlen": _context_field("saltlen"),
}


def decoder(name: str) -> Decoder | None:
    base, _, family = name.partition(":")
    if base in ARGON2_DECODERS and not family:
        return ARGON2_DECODERS[base]
    make = _FAMILY_DECODERS.get(base)
    return make(family) if make is not None and family else None
