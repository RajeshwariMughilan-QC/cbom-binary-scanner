"""Every byte of code is scanned: partial unwind tables and very large scopes."""

from __future__ import annotations

import itertools

from cbom_binary_scanner._internal.native.functions import (
    FunctionScope,
    _CodeRange,
    _with_gaps,
)
from cbom_binary_scanner._internal.native.instruction_constants import (
    _WINDOW_BYTES,
    _WINDOW_OVERLAP,
    _windowed,
)


def test_code_no_unwind_entry_covers_is_still_a_scope() -> None:
    """A garble build's `.eh_frame` covered 44 stubs; the rest of `.text` was not scanned."""
    code = [_CodeRange(0x1000, 0x9000, 0x401000)]
    described = [
        FunctionScope(0x2000, 0x2100, "eh_frame"),
        FunctionScope(0x5000, 0x5200, "eh_frame"),
    ]

    scopes = _with_gaps(described, code)

    assert [(s.start, s.end, s.source) for s in sorted(scopes, key=lambda s: s.start)] == [
        (0x1000, 0x2000, "gap"),
        (0x2000, 0x2100, "eh_frame"),
        (0x2100, 0x5000, "gap"),
        (0x5000, 0x5200, "eh_frame"),
        (0x5200, 0x9000, "gap"),
    ]


def test_alignment_padding_between_functions_is_not_a_gap() -> None:
    code = [_CodeRange(0x1000, 0x1200, 0x401000)]
    described = [FunctionScope(0x1000, 0x10F0, "pdata"), FunctionScope(0x1100, 0x1200, "pdata")]
    assert _with_gaps(described, code) == described


def test_no_unwind_entries_falls_back_to_whole_sections() -> None:
    code = [_CodeRange(0x1000, 0x9000, 0x401000)]
    assert _with_gaps([], code) == [FunctionScope(0x1000, 0x9000, "section")]


def test_a_scope_too_large_to_decode_is_cut_into_overlapping_windows() -> None:
    """Decoding only the first MiB of a Go `.text` missed MD5 and SHA-1 beyond it."""
    big = FunctionScope(0, 3 << 20, "section")  # past the 1 MiB decode limit
    small = FunctionScope(4 << 20, (4 << 20) + 100, "eh_frame")

    windows = _windowed((big, small))

    assert windows[-1] == small
    cut = windows[:-1]
    assert cut[0].start == 0 and cut[-1].end == big.end
    assert all(w.end - w.start <= _WINDOW_BYTES for w in cut)
    # consecutive windows overlap, so a function up to the overlap is whole in one
    assert all(b.start == a.end - _WINDOW_OVERLAP for a, b in itertools.pairwise(cut))
    for function_start in range(0, big.end - _WINDOW_OVERLAP, 1000):
        end = function_start + _WINDOW_OVERLAP
        assert any(w.start <= function_start and end <= w.end for w in cut)
