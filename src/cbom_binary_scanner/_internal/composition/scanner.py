"""M5's native library fingerprinter — the same symbol-matching mechanism
``native/api_markers.py`` already uses (``symbol.encode("ascii") in data``,
no new scanning technique), plus a version-string layer on top of it, over
``library_profiles.py``'s hand-curated table.

Reuses ``evidence.py``'s ``Confidence`` (no new confidence enum) and
``dispatch/router.py``'s existing ``_SCAN_WINDOW_BYTES`` bound (never an
unbounded regex scan over attacker-controlled data).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from cbom_binary_scanner._internal.composition.library_profiles import (
    ALL_LIBRARY_PROFILES,
    LibraryProfile,
)
from cbom_binary_scanner._internal.dispatch.router import _SCAN_WINDOW_BYTES
from cbom_binary_scanner._internal.evidence import Confidence
from cbom_binary_scanner._internal.native.elf import parse_elf
from cbom_binary_scanner._internal.native.pe_imports import parse_pe_imports
from cbom_binary_scanner._internal.native.pe_version import parse_pe_version_info

# The pair this codebase currently needs to disambiguate (BoringSSL's
# version-banner literal is a strict subset signal of OpenSSL's own symbol
# surface — see library_profiles.py's module docstring for why the real
# discriminator is the "BoringSSL" name literal, not the
# OPENSSL_IS_BORINGSSL macro originally proposed). A dict, not a single
# constant, so a second pairing is a data addition, not a redesign.
_DISCRIMINATES_AGAINST: dict[str, str] = {"BoringSSL": "OpenSSL"}
# OpenSSL-API-compatible forks that suppress the redundant OpenSSL attribution
# only when they named themselves in their own version banner: a symbol-only
# match is weaker (libretls, for one, exports libtls's `tls_init` on top of
# real OpenSSL), and suppressing on it would hide a genuine OpenSSL.
_DISCRIMINATES_AGAINST_WHEN_BANNERED: dict[str, str] = {
    "LibreSSL": "OpenSSL",
    "AWS-LC": "OpenSSL",
}

# NSS's own real version macro is two-component ("3.125", no patch digit —
# see library_profiles.py's NSS_PROFILE comment); every other library here
# cites a real three-component X.Y.Z, so this accepts an optional third
# group rather than requiring it unconditionally.
_SEMVER_RE = re.compile(rb"\d+\.\d+(?:\.\d+)?")

# A real, confirmed collision — not a hypothetical. Every gcc/clang toolchain
# stamps a compiler-identification comment into the object files it produces
# (the ELF `.comment` section, which an unstripped `.a`'s member objects
# carry), and that comment is itself bare-semver-shaped:
# `"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0"`. Confirmed by direct
# inspection of this project's own real corpus fixtures
# (corpus/build/wolfssl/gcc-O0/libwolfssl.a, corpus/build/libsodium/gcc-O0/
# libsodium.a): this compiler-version text sorts *earlier* in the file than
# wolfSSL's real "5.7.4"/libsodium's real "1.0.20" library-version literal,
# so a naive "first regex match anywhere in the window" would misreport the
# *compiler's* version as the library's. Both toolchains this project's own
# corpus recipes use (`corpus/recipes.py`'s COMPILERS = ("gcc", "clang"))
# stamp a recognizable, literal prefix — filtering matches that fall shortly
# after either prefix removes this exact collision without rejecting a
# real, standalone version literal (verified: neither "5.7.4" nor "1.0.20"
# has either prefix in the 80 bytes before it — see test_scanner.py).
_TOOLCHAIN_COMMENT_MARKERS = (b"GCC:", b"clang version")
_TOOLCHAIN_COMMENT_LOOKBACK = 80

# A second real, confirmed collision, found the same way as the toolchain-
# comment one above: by testing this scanner against real official Debian/
# Ubuntu package builds of GnuTLS and NSS (corpus/build/{gnutls,nss}/
# system-package/, fetched by fetch_deb_fixtures.py). Both binaries' ELF
# symbol-versioning sections (.gnu.version_d/.gnu.version_r) store bare
# "LIBNAME_X.Y[.Z]" strings for every versioned symbol they export — e.g.
# GnuTLS's own build carries "GLIBC_2.34", "IDN2_0.0.0", "HOGWEED_6" (real,
# confirmed present), and NSS's carries "NSS_3.2", "NSS_3.2.1", "NSS_3.3" and
# dozens more (also real, confirmed present) — every one of these is
# bare-semver-shaped once the "LIBNAME_" prefix is stripped, and several sort
# *earlier* in the file than the real GNUTLS_VERSION/NSS_VERSION literal
# ("3.8.13"/"3.127"). A naive "first match, filtered only for toolchain
# noise" reports "0.0.0" (from "IDN2_0.0.0") or "3.2" (from "NSS_3.2") as the
# library's own version instead.
#
# The real, generalizable fix: a genuine standalone version literal
# (GNUTLS_VERSION, NSS_VERSION, and every other bare/full version string this
# table cites) is its own separate NUL-terminated string in the binary's
# string table, so the byte immediately before it is always NUL (or it's the
# very first byte of the scan window). A "LIBNAME_X.Y.Z" symbol-version
# string is a *single* string with the library-name prefix baked in, so the
# byte immediately before the numeric part is always an identifier character
# (a letter, digit, or underscore from that prefix) — never NUL. Confirmed
# against both real fixtures: rejecting any match not immediately preceded by
# NUL (or window-start) discards every real "LIBNAME_X.Y[.Z]" decoy while
# still matching GnuTLS's real "3.8.13" and NSS's real "3.127" — see
# test_scanner.py.
_IDENTIFIER_CHAR_BEFORE_MATCH = frozenset(
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
)

# A third real collision, found by the same real-fixture testing: raw
# compiled machine code (the ELF `.text` section) is not text at all, but a
# bare digit-and-dot regex has no way to know that — a handful of x86-64
# instruction-encoding bytes in the real GnuTLS `.so` happen to spell out
# "1.3.6.1." (confirmed by direct inspection: it sits between opcode bytes
# `H\xb8` and `H9\x03u\xd4`, nowhere near any string table, almost certainly
# a coincidental byte pattern from an inlined OID-prefix comparison). Unlike
# a real string, what follows it (`H9\x03u\xd4H\xb8...`) contains bytes that
# never appear in printable ASCII text (`\x03`, `\xd4`, ...) — whereas every
# real version literal confirmed in this table (including LibTomCrypt's own
# "LibTomCrypt 1.18.2 (www.libtom.net)\n", which has real *text* after the
# version digits, not an immediate NUL) is followed by nothing but printable
# ASCII/whitespace up to its own NUL terminator. Requiring a short lookahead
# after the match to be entirely printable-or-NUL (never a raw control/high
# byte) discards this code-noise match without rejecting LibTomCrypt's real,
# longer trailing text.
_TRAILING_LOOKAHEAD_BYTES = 16
_PRINTABLE_OR_WHITESPACE = frozenset(bytes((b,)) for b in range(0x20, 0x7F)) | {b"\t", b"\n", b"\r"}

# A fourth real finding, also from testing against the real GnuTLS `.so`: it
# genuinely embeds *two* distinct standalone, NUL-terminated, bare-semver-
# shaped strings close together — "0.3.4" (confirmed: sits inside a debug
# string block referencing "Using %s buffer allocator...", almost certainly
# some other embedded library's version text, not GnuTLS's own) immediately
# followed by "3.8.13" (GnuTLS's real `GNUTLS_VERSION`). Neither the
# identifier-prefix nor the printable-suffix filter above can tell these
# apart — both are equally "real, standalone strings". What *does*
# discriminate them: "3.8.13" also appears a second time elsewhere in the
# file, close to (within ~64 KB of) real occurrences of
# `gnutls_global_init`/`gnutls_certificate_allocate_credentials`, while
# "0.3.4" appears only once, nowhere near any cited symbol occurrence.
# `_closest_candidate_to_any_symbol` scores every surviving candidate by its
# distance to the *nearest* occurrence of any corroborating symbol — not
# merely "is any symbol present anywhere in the window", which both
# candidates would satisfy — and keeps the closest one.


@dataclass(frozen=True)
class LibraryFingerprint:
    name: str
    ecosystem: str
    version: str | None  # None when only a symbol matched, never guessed
    confidence: Confidence  # HIGH for a version-string match, LOW for symbol-only
    source: str  # "version_string" | "symbol_marker" | "pe_versioninfo"


def _is_toolchain_comment_noise(window: bytes, start: int) -> bool:
    lookback_start = max(0, start - _TOOLCHAIN_COMMENT_LOOKBACK)
    context = window[lookback_start:start]
    return any(marker in context for marker in _TOOLCHAIN_COMMENT_MARKERS)


def _is_symbol_version_suffix(window: bytes, start: int) -> bool:
    """True when ``start`` is not the beginning of its own NUL-terminated
    string — i.e. the match is the numeric tail of a longer identifier like
    ``"NSS_3.2"`` or ``"IDN2_0.0.0"`` (real ELF symbol-versioning strings),
    not a genuine standalone version literal. See the module-level comment
    above ``_IDENTIFIER_CHAR_BEFORE_MATCH`` for the real collision this
    guards against."""
    if start == 0:
        return False
    return window[start - 1] in _IDENTIFIER_CHAR_BEFORE_MATCH


def _is_followed_by_binary_noise(window: bytes, end: int) -> bool:
    """True when the short run of bytes after the match contains anything
    that never appears in real printable text — a real version literal's
    trailing text (up to its own NUL terminator, however far away that is —
    LibTomCrypt's real literal has 20+ characters of trailing text before
    its NUL) is always printable ASCII/whitespace; raw machine-code bytes
    are not. See the module-level comment above ``_TRAILING_LOOKAHEAD_BYTES``
    for the real collision this guards against."""
    lookahead = window[end : end + _TRAILING_LOOKAHEAD_BYTES]
    nul_index = lookahead.find(b"\x00")
    if nul_index != -1:
        lookahead = lookahead[:nul_index]
    return any(lookahead[i : i + 1] not in _PRINTABLE_OR_WHITESPACE for i in range(len(lookahead)))


def _find_standalone_matches(pattern: re.Pattern[bytes], window: bytes) -> list[re.Match[bytes]]:
    return [
        match
        for match in pattern.finditer(window)
        if not _is_toolchain_comment_noise(window, match.start())
        and not _is_symbol_version_suffix(window, match.start())
        and not _is_followed_by_binary_noise(window, match.end())
    ]


_SYMBOL_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
# Decorations a toolchain puts in front of a C name: PE import thunks
# (`__imp_`, `__imp__` on 32-bit) and the Mach-O / 32-bit-PE leading `_`.
_SYMBOL_DECORATIONS = (b"__imp__", b"__imp_", b"_")


def _is_whole_symbol(window: bytes, start: int, needle: bytes) -> bool:
    """A symbol match must be the whole name. As a raw substring, LibreSSL's
    `tls_init` matched inside GnuTLS's `gnutls_init` and BoringSSL's
    `aead_tls_init`, attributing LibreSSL to both. Itanium-mangled needles
    (`_ZN8CryptoPP`) are length-prefixed and so self-delimiting on the right."""
    end = start + len(needle)
    if not needle.startswith(b"_Z") and end < len(window) and window[end] in _SYMBOL_BYTES:
        return False
    left = start
    for decoration in _SYMBOL_DECORATIONS:
        if window[max(0, left - len(decoration)) : left] == decoration:
            left -= len(decoration)
            break
    return left == 0 or window[left - 1] not in _SYMBOL_BYTES


def _symbol_offsets(symbols: tuple[str, ...], window: bytes) -> list[int]:
    offsets = []
    for symbol in symbols:
        needle = symbol.encode("ascii")
        start = 0
        while (idx := window.find(needle, start)) != -1:
            if _is_whole_symbol(window, idx, needle):
                offsets.append(idx)
            start = idx + 1
    return offsets


def _closest_candidate_to_any_symbol(
    candidates: list[re.Match[bytes]], symbol_offsets: list[int]
) -> re.Match[bytes]:
    """Among several equally "standalone" bare-semver candidates (a real,
    confirmed case — see the module-level comment above this function's
    call site), the one nearest to a real occurrence of a corroborating
    symbol is far more likely to be this library's own version literal than
    an unrelated embedded string that merely happens to look like one."""

    def distance(match: re.Match[bytes]) -> int:
        return min(abs(match.start() - offset) for offset in symbol_offsets)

    return min(candidates, key=distance)


def _extract_semver(text: bytes) -> str | None:
    match = _SEMVER_RE.search(text)
    return match.group().decode("ascii") if match is not None else None


def _has_any_symbol(symbols: tuple[str, ...], window: bytes) -> bool:
    return bool(_symbol_offsets(symbols, window))


def _fingerprint_profile(profile: LibraryProfile, window: bytes) -> LibraryFingerprint | None:
    for pattern in profile.version_patterns:
        candidates = _find_standalone_matches(pattern, window)
        if not candidates:
            continue
        if profile.bare_version:
            # A bare X.Y.Z literal with no corroborating symbol anywhere in
            # the window proves nothing library-specific — almost certainly
            # a different component's own version string. Discard rather
            # than misattribute; fall through to the symbol-only path
            # below, which independently requires its own symbol hit.
            symbol_offsets = _symbol_offsets(profile.symbols, window)
            if not symbol_offsets:
                continue
            matched = _closest_candidate_to_any_symbol(candidates, symbol_offsets).group()
        else:
            matched = candidates[0].group()
        return LibraryFingerprint(
            name=profile.name,
            ecosystem=profile.ecosystem,
            version=_extract_semver(matched),
            confidence=Confidence.HIGH,
            source="version_string",
        )

    if _has_any_symbol(profile.symbols, window):
        return LibraryFingerprint(
            name=profile.name,
            ecosystem=profile.ecosystem,
            version=None,
            confidence=Confidence.LOW,
            source="symbol_marker",
        )
    return None


def find_library_fingerprints(data: bytes) -> tuple[LibraryFingerprint, ...]:
    """Scans ``data[:_SCAN_WINDOW_BYTES]`` for every profile in
    ``ALL_LIBRARY_PROFILES``. BoringSSL is evaluated before OpenSSL (see
    that tuple's own ordering comment) so its discriminator can suppress a
    redundant OpenSSL attribution for the same binary — BoringSSL is
    API-compatible with OpenSSL by design, so its symbol surface alone would
    otherwise also satisfy OpenSSL's symbol-only fallback path."""
    window = data[:_SCAN_WINDOW_BYTES]
    fingerprints: list[LibraryFingerprint] = []
    suppressed: set[str] = set()

    for profile in ALL_LIBRARY_PROFILES:
        if profile.name in suppressed:
            continue
        fingerprint = _fingerprint_profile(profile, window)
        if fingerprint is None:
            continue
        fingerprints.append(fingerprint)
        discriminates = _DISCRIMINATES_AGAINST.get(profile.name)
        if discriminates is not None:
            suppressed.add(discriminates)
        bannered = _DISCRIMINATES_AGAINST_WHEN_BANNERED.get(profile.name)
        if bannered is not None and fingerprint.source == "version_string":
            suppressed.add(bannered)

    fingerprints = _drop_imported_only(fingerprints, data, window)
    fingerprints = _drop_boringssl_under_named_fork(fingerprints)
    return _apply_pe_version_info(tuple(fingerprints), data)


def _imported_names(data: bytes) -> frozenset[str]:
    """Names this file *imports* (undefined ELF dynamic symbols, PE import
    table) — names it uses from another library rather than contains."""
    if data[:4] == b"\x7fELF":
        return frozenset(parse_elf(data).imported_symbols)
    if data[:2] == b"MZ":
        return frozenset(parse_pe_imports(data).imported_functions)
    return frozenset()


def _drop_imported_only(
    fingerprints: list[LibraryFingerprint], data: bytes, window: bytes
) -> list[LibraryFingerprint]:
    """A symbol-only fingerprint whose every matched symbol is an import is a
    dependency, not a component: GnuTLS calls `nettle_sha256_init` from
    libnettle, it does not contain Nettle."""
    symbol_only = [fp for fp in fingerprints if fp.source == "symbol_marker"]
    if not symbol_only:
        return fingerprints
    imported = _imported_names(data)
    if not imported:
        return fingerprints
    profiles = {profile.name: profile for profile in ALL_LIBRARY_PROFILES}
    kept = []
    for fp in fingerprints:
        profile = profiles.get(fp.name)
        if fp.source == "symbol_marker" and profile is not None:
            present = [s for s in profile.symbols if _symbol_offsets((s,), window)]
            if present and all(s in imported for s in present):
                continue
        kept.append(fp)
    return kept


# Forks that inherited BoringSSL's EVP_AEAD API surface: AWS-LC is derived from
# BoringSSL, and LibreSSL ported the API. Next to one of them identified by its
# own version banner, an unversioned BoringSSL match is that fork's surface.
_BORINGSSL_DERIVED_FORKS = frozenset({"AWS-LC", "LibreSSL"})


def _drop_boringssl_under_named_fork(
    fingerprints: list[LibraryFingerprint],
) -> list[LibraryFingerprint]:
    if not any(
        fp.name in _BORINGSSL_DERIVED_FORKS and fp.version is not None for fp in fingerprints
    ):
        return fingerprints
    return [fp for fp in fingerprints if not (fp.name == "BoringSSL" and fp.version is None)]


def _apply_pe_version_info(
    fingerprints: tuple[LibraryFingerprint, ...], data: bytes
) -> tuple[LibraryFingerprint, ...]:
    """A Windows DLL that names itself in its `VERSIONINFO` resource states its
    own version: that replaces any version read off a nearby number. For the
    *other* libraries in the same image a bare-number version is a guess the
    resource now contradicts the provenance of, so it is withdrawn."""
    if data[:2] != b"MZ":
        return fingerprints
    info = parse_pe_version_info(data)
    if info is None:
        return fingerprints
    product = " ".join(
        info.get(key) or ""
        for key in ("ProductName", "FileDescription", "InternalName", "CompanyName")
    ).lower()
    version_text = info.get("ProductVersion") or info.get("FileVersion") or ""
    declared = _SEMVER_RE.search(version_text.encode("ascii", errors="ignore"))
    bare = {profile.name for profile in ALL_LIBRARY_PROFILES if profile.bare_version}
    out = []
    for fp in fingerprints:
        if declared is not None and re.search(rf"\b{re.escape(fp.name.lower())}\b", product):
            fp = LibraryFingerprint(
                name=fp.name,
                ecosystem=fp.ecosystem,
                version=declared.group().decode("ascii"),
                confidence=Confidence.HIGH,
                source="pe_versioninfo",
            )
        elif fp.name in bare and fp.version is not None:
            fp = LibraryFingerprint(
                name=fp.name,
                ecosystem=fp.ecosystem,
                version=None,
                confidence=Confidence.LOW,
                source="symbol_marker",
            )
        out.append(fp)
    return tuple(out)
