"""Go ``pclntab`` symbol recovery (N2-adjacent — see
``docs/research/0002-go-pclntab-symbol-recovery.md``).

Every binary the Go toolchain produces embeds ``pclntab``, a PC→function-name
table the runtime needs for stack traces. **It survives ``-ldflags="-s -w"``**,
which strips the ordinary symbol table, so it is the one reliable way to get
function names out of the statically-linked, symbol-poor binaries Go produces —
exactly the artifact class N2's import/export scanning is blind to.

Measured on a real ``docker.exe`` (dossier 0002): 40,020 function names, of
which 14 of 21 crypto packages name an algorithm the rest of the scanner
reports nothing for — ECDSA, ECDH, Ed25519 and shipped DES/RC4/MD5 among them.

**The linked-not-invoked property.** Go's linker does dead-code elimination, so
a name being present means the function was retained because something
references it. That is stronger than a constant sitting in an unreferenced
vendored table, and it is why these hits carry
``ReachabilityStatus.REACHABLE`` at low confidence rather than ``UNKNOWN``.
It is not proof — ``reflect`` and ``//go:linkname`` retain otherwise-dead code
— so the claim stays "linked, not proven invoked" and ``invoked`` stays
``UNKNOWN``. Only M6 may say otherwise.

**Why the header is validated rather than trusted.** The magic is four bytes,
and a 40 MB binary contains many four-byte sequences. Worse, the modern header
carries a reserved slot where ``textStart`` used to live, and reading the
header without accounting for it yields a ``funcnameOffset`` that is actually a
virtual address — which, on a large enough binary, still lands inside the name
table and produces convincing output. That misparse passes on ``kubectl.exe``
and fails on ``docker.exe``; see dossier 0002. ``_plausible_name_table`` is the
check that catches it, and it is not optional.
"""

from __future__ import annotations

import bisect
import itertools
import re
import struct
from dataclasses import dataclass
from enum import Enum

# Magics are chosen so a byte-swapped read never collides with another valid
# magic, which is how the format communicates endianness (go/src/internal/abi).
# The bool is whether the header carries the reserved slot that used to hold
# `textStart` between `nfiles` and `funcnameOffset`.
_GO12_MAGIC = 0xFFFFFFFB
_FORMATS: dict[int, tuple[str, bool]] = {
    0xFFFFFFFA: ("go1.16-1.17", False),
    0xFFFFFFF0: ("go1.18-1.19", True),
    0xFFFFFFF1: ("go1.20+", True),
}

# A header offset larger than this is not an offset — it is a virtual address
# that got read out of the reserved slot. Real `funcnameOffset` values sit a
# few dozen bytes past the header.
_MAX_SANE_HEADER_OFFSET = 0x100000

# Go symbol names are ASCII; generics and method values push the alphabet wide
# (`[]`, `*`, `{`, `;`) but never outside printable ASCII.
_GO_NAME = re.compile(rb"^[\x20-\x7e]+$")


class GoCryptoKind(Enum):
    """What migration question a package answers. Asymmetric and KEM/signature
    packages are the ones that generate a migration ticket; the rest are
    inventory."""

    ASYMMETRIC = "asymmetric"
    POST_QUANTUM = "post_quantum"
    PROTOCOL = "protocol"
    SYMMETRIC = "symmetric"
    HASH_MAC_KDF = "hash_mac_kdf"
    RANDOM = "random"


@dataclass(frozen=True)
class _Pkg:
    registry_ref: str
    kind: GoCryptoKind
    operation: str


# Go import path -> what it means. Keyed on the exact package path; a name
# matches when it is `<path>.<something>`, never on substring, so
# `crypto/ed25519` cannot be claimed by a package merely containing that text.
#
# Deliberately *not* exhaustive over the crypto tree: a package earns an entry
# when its presence names an algorithm. `crypto/subtle` and `crypto/internal/
# alias` are real crypto packages that name nothing, so they are absent rather
# than mapped to a vague label.
_PACKAGES: dict[str, _Pkg] = {
    # --- Asymmetric: quantum-vulnerable, each one a migration ticket. -------
    "crypto/rsa": _Pkg("rsa", GoCryptoKind.ASYMMETRIC, "RSA operation"),
    "crypto/dsa": _Pkg("dsa", GoCryptoKind.ASYMMETRIC, "DSA signature"),
    "crypto/ecdsa": _Pkg("ecdsa", GoCryptoKind.ASYMMETRIC, "ECDSA signature"),
    "crypto/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
    "crypto/ecdh": _Pkg("ecdh", GoCryptoKind.ASYMMETRIC, "elliptic-curve key agreement"),
    "crypto/elliptic": _Pkg("elliptic-curve", GoCryptoKind.ASYMMETRIC, "elliptic-curve arithmetic"),
    "crypto/internal/nistec": _Pkg(
        "nist-curves", GoCryptoKind.ASYMMETRIC, "NIST curve point arithmetic"
    ),
    "crypto/internal/edwards25519": _Pkg(
        "ed25519", GoCryptoKind.ASYMMETRIC, "Edwards-curve field arithmetic"
    ),
    "crypto/internal/bigmod": _Pkg(
        "modular-arithmetic", GoCryptoKind.ASYMMETRIC, "constant-time modular arithmetic"
    ),
    "golang.org/x/crypto/curve25519": _Pkg(
        "curve25519", GoCryptoKind.ASYMMETRIC, "X25519 key agreement"
    ),
    "golang.org/x/crypto/ed25519": _Pkg("ed25519", GoCryptoKind.ASYMMETRIC, "EdDSA signature"),
    # --- Post-quantum. The package path names the parameter set where the -----
    # NTT constant tables structurally cannot (X1 knowledge base: the zeta
    # table is byte-identical across a whole scheme).
    "crypto/internal/fips140/mlkem": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM operation"),
    "crypto/internal/fips140/mldsa": _Pkg("ml-dsa", GoCryptoKind.POST_QUANTUM, "ML-DSA signature"),
    "crypto/mlkem": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM operation"),
    # --- Protocol and certificate context. ----------------------------------
    "crypto/tls": _Pkg("tls", GoCryptoKind.PROTOCOL, "TLS protocol implementation"),
    "crypto/x509": _Pkg("x.509", GoCryptoKind.PROTOCOL, "X.509 certificate handling"),
    "golang.org/x/crypto/ssh": _Pkg("ssh", GoCryptoKind.PROTOCOL, "SSH protocol implementation"),
    "golang.org/x/crypto/acme": _Pkg("acme", GoCryptoKind.PROTOCOL, "ACME certificate issuance"),
    "golang.org/x/crypto/openpgp": _Pkg("openpgp", GoCryptoKind.PROTOCOL, "OpenPGP"),
    # --- Symmetric. ---------------------------------------------------------
    "crypto/aes": _Pkg("aes", GoCryptoKind.SYMMETRIC, "AES block cipher"),
    "crypto/des": _Pkg("des", GoCryptoKind.SYMMETRIC, "DES/3DES block cipher"),
    "crypto/rc4": _Pkg("rc4", GoCryptoKind.SYMMETRIC, "RC4 stream cipher"),
    "crypto/cipher": _Pkg(
        "block-cipher-mode", GoCryptoKind.SYMMETRIC, "block cipher mode of operation"
    ),
    "crypto/chacha20poly1305": _Pkg(
        "chacha20-poly1305", GoCryptoKind.SYMMETRIC, "AEAD construction"
    ),
    "golang.org/x/crypto/chacha20": _Pkg("chacha20", GoCryptoKind.SYMMETRIC, "ChaCha20 stream"),
    "golang.org/x/crypto/chacha20poly1305": _Pkg(
        "chacha20-poly1305", GoCryptoKind.SYMMETRIC, "AEAD construction"
    ),
    "golang.org/x/crypto/blowfish": _Pkg("blowfish", GoCryptoKind.SYMMETRIC, "Blowfish"),
    "golang.org/x/crypto/cast5": _Pkg("cast5", GoCryptoKind.SYMMETRIC, "CAST5"),
    "golang.org/x/crypto/twofish": _Pkg("twofish", GoCryptoKind.SYMMETRIC, "Twofish"),
    "golang.org/x/crypto/xtea": _Pkg("xtea", GoCryptoKind.SYMMETRIC, "XTEA"),
    "golang.org/x/crypto/salsa20": _Pkg("salsa20", GoCryptoKind.SYMMETRIC, "Salsa20 stream"),
    "golang.org/x/crypto/nacl": _Pkg("nacl", GoCryptoKind.SYMMETRIC, "NaCl box/secretbox"),
    # --- Hash, MAC, KDF. ----------------------------------------------------
    "crypto/md5": _Pkg("md5", GoCryptoKind.HASH_MAC_KDF, "MD5 digest"),
    "crypto/sha1": _Pkg("sha-1", GoCryptoKind.HASH_MAC_KDF, "SHA-1 digest"),
    "crypto/sha256": _Pkg("sha-256", GoCryptoKind.HASH_MAC_KDF, "SHA-256 digest"),
    "crypto/sha512": _Pkg("sha-512", GoCryptoKind.HASH_MAC_KDF, "SHA-512 digest"),
    "crypto/sha3": _Pkg("sha-3", GoCryptoKind.HASH_MAC_KDF, "SHA-3 digest"),
    "crypto/hmac": _Pkg("hmac", GoCryptoKind.HASH_MAC_KDF, "HMAC"),
    "crypto/pbkdf2": _Pkg("pbkdf2", GoCryptoKind.HASH_MAC_KDF, "PBKDF2 derivation"),
    "crypto/hkdf": _Pkg("hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF derivation"),
    "golang.org/x/crypto/sha3": _Pkg("sha-3", GoCryptoKind.HASH_MAC_KDF, "SHA-3 digest"),
    "golang.org/x/crypto/blake2b": _Pkg("blake2b", GoCryptoKind.HASH_MAC_KDF, "BLAKE2b digest"),
    "golang.org/x/crypto/blake2s": _Pkg("blake2s", GoCryptoKind.HASH_MAC_KDF, "BLAKE2s digest"),
    "golang.org/x/crypto/ripemd160": _Pkg(
        "ripemd-160", GoCryptoKind.HASH_MAC_KDF, "RIPEMD-160 digest"
    ),
    "golang.org/x/crypto/md4": _Pkg("md4", GoCryptoKind.HASH_MAC_KDF, "MD4 digest"),
    "golang.org/x/crypto/argon2": _Pkg("argon2", GoCryptoKind.HASH_MAC_KDF, "Argon2 derivation"),
    "golang.org/x/crypto/bcrypt": _Pkg("bcrypt", GoCryptoKind.HASH_MAC_KDF, "bcrypt derivation"),
    "golang.org/x/crypto/scrypt": _Pkg("scrypt", GoCryptoKind.HASH_MAC_KDF, "scrypt derivation"),
    "golang.org/x/crypto/pbkdf2": _Pkg("pbkdf2", GoCryptoKind.HASH_MAC_KDF, "PBKDF2 derivation"),
    "golang.org/x/crypto/hkdf": _Pkg("hkdf", GoCryptoKind.HASH_MAC_KDF, "HKDF derivation"),
    # --- CSPRNG. ------------------------------------------------------------
    "crypto/rand": _Pkg("csprng", GoCryptoKind.RANDOM, "cryptographic random source"),
    # W1 P4: x/crypto packages the standard library vendors into crypto/tls,
    # and go1.22-1.23's internal homes of HPKE and ML-KEM.
    "golang.org/x/crypto/poly1305": _Pkg("poly1305", GoCryptoKind.SYMMETRIC, "one-time MAC"),
    "golang.org/x/crypto/internal/poly1305": _Pkg(
        "poly1305", GoCryptoKind.SYMMETRIC, "one-time MAC"
    ),
    "crypto/internal/hpke": _Pkg("hpke", GoCryptoKind.ASYMMETRIC, "hybrid public-key encryption"),
    "crypto/internal/mlkem768": _Pkg("ml-kem", GoCryptoKind.POST_QUANTUM, "ML-KEM-768 KEM"),
}

# Facts only a function name carries: which RSA scheme, which SHA-2
# truncation, which TLS PRF. Exact standard-library API names; a name matches
# when it is the key or a closure/method under it (`crypto/tls.prf12.func1`).
_FUNCTIONS: dict[str, _Pkg] = {
    "crypto/rsa.EncryptOAEP": _Pkg("rsa-oaep", GoCryptoKind.ASYMMETRIC, "RSA-OAEP encryption"),
    "crypto/rsa.DecryptOAEP": _Pkg("rsa-oaep", GoCryptoKind.ASYMMETRIC, "RSA-OAEP decryption"),
    "crypto/rsa.SignPSS": _Pkg("rsa-pss", GoCryptoKind.ASYMMETRIC, "RSA-PSS signature"),
    "crypto/rsa.VerifyPSS": _Pkg("rsa-pss", GoCryptoKind.ASYMMETRIC, "RSA-PSS verification"),
    "crypto/sha256.New224": _Pkg("sha-224", GoCryptoKind.HASH_MAC_KDF, "SHA-224 digest"),
    "crypto/sha256.Sum224": _Pkg("sha-224", GoCryptoKind.HASH_MAC_KDF, "SHA-224 digest"),
    "crypto/sha512.New384": _Pkg("sha-384", GoCryptoKind.HASH_MAC_KDF, "SHA-384 digest"),
    "crypto/sha512.Sum384": _Pkg("sha-384", GoCryptoKind.HASH_MAC_KDF, "SHA-384 digest"),
    "crypto/sha512.New512_224": _Pkg(
        "sha-512/224", GoCryptoKind.HASH_MAC_KDF, "SHA-512/224 digest"
    ),
    "crypto/sha512.Sum512_224": _Pkg(
        "sha-512/224", GoCryptoKind.HASH_MAC_KDF, "SHA-512/224 digest"
    ),
    "crypto/sha512.New512_256": _Pkg(
        "sha-512/256", GoCryptoKind.HASH_MAC_KDF, "SHA-512/256 digest"
    ),
    "crypto/sha512.Sum512_256": _Pkg(
        "sha-512/256", GoCryptoKind.HASH_MAC_KDF, "SHA-512/256 digest"
    ),
    "crypto/des.NewTripleDESCipher": _Pkg("3des", GoCryptoKind.SYMMETRIC, "3DES block cipher"),
    "crypto/tls.prf10": _Pkg("tls-prf", GoCryptoKind.PROTOCOL, "TLS 1.0/1.1 PRF"),
    "crypto/tls.prf12": _Pkg("tls-prf", GoCryptoKind.PROTOCOL, "TLS 1.2 PRF"),
    "golang.org/x/crypto/chacha20poly1305.NewX": _Pkg(
        "xchacha20", GoCryptoKind.SYMMETRIC, "XChaCha20-Poly1305 AEAD"
    ),
    "golang.org/x/crypto/sha3.NewShake128": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE128 XOF"
    ),
    "golang.org/x/crypto/sha3.NewShake256": _Pkg(
        "shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE256 XOF"
    ),
    "crypto/sha3.NewSHAKE128": _Pkg("shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE128 XOF"),
    "crypto/sha3.NewSHAKE256": _Pkg("shake", GoCryptoKind.HASH_MAC_KDF, "SHAKE256 XOF"),
}

# Go modules are vendored by copying the tree under `<module>/vendor/`, so the
# same package shows up as e.g.
# `github.com/docker/cli/vendor/golang.org/x/crypto/ssh.NewClient`.
# Normalising to the upstream path is what makes one table entry cover both.
# The standard library vendors x/crypto with no module prefix at all
# (`vendor/golang.org/x/crypto/hkdf.Extract`), so the prefix is optional — a
# required one hid crypto/tls's HKDF, Poly1305 and ChaCha20-Poly1305.
_VENDOR = re.compile(r"^(?:.*?/)?vendor/")


@dataclass(frozen=True)
class GoPclntabHeader:
    offset: int
    go_version: str
    ptr_size: int
    little_endian: bool
    nfunc: int
    funcname_start: int
    funcname_end: int
    pcln_offset: int
    """Offset of ``functab`` from the header — the entry point for address
    recovery (:func:`build_function_index`)."""
    text_start: int | None
    """Base address ``functab`` entry offsets are relative to, on go1.18+.

    ``None`` on go1.16/1.17, where ``functab`` stores absolute addresses and no
    base is needed, and also on any build that leaves the reserved slot empty —
    see :func:`build_function_index` for what that costs.
    """


@dataclass(frozen=True)
class GoFunction:
    """One recovered function: where it starts and what it is called."""

    address: int
    name: str


@dataclass(frozen=True)
class GoFunctionIndex:
    """Every function in the binary, sorted by address, for address→name lookup.

    This is what lets *other* producers name their hits. A hardware-instruction
    marker or a dynamic observation carries a code address; on a stripped Go
    binary nothing else in the scanner can turn that into a symbol.

    ``addresses_are_absolute`` says whether :attr:`functions` carry real virtual
    addresses or offsets from an unknown text base — callers that intend to
    compare against an address from elsewhere must check it, because comparing
    a relative offset to a virtual address silently yields a wrong name rather
    than no name.
    """

    functions: tuple[GoFunction, ...]
    addresses_are_absolute: bool
    text_end: int
    """Address just past the last function, from ``functab``'s trailing
    sentinel entry — the upper bound that stops :meth:`function_at` attributing
    an address beyond the text segment to the final function."""

    addresses: tuple[int, ...]
    """``functions``' addresses, precomputed so :meth:`function_at` can bisect
    without rebuilding the key list on every call — this gets called once per
    hit, not once per binary."""

    def function_at(self, address: int) -> GoFunction | None:
        """The function containing ``address``, or ``None`` if none does.

        Binary search over the sorted entries: Go lays ``functab`` out in
        ascending address order and the runtime relies on that ordering for
        stack unwinding, so it is a format guarantee, not an observation.
        """
        if not self.functions or address < self.addresses[0] or address >= self.text_end:
            return None
        index = bisect.bisect_right(self.addresses, address) - 1
        return self.functions[index] if index >= 0 else None


@dataclass(frozen=True)
class GoSymbolHit:
    """One crypto package found named in ``funcnametab``.

    ``function`` is the first function name seen for the package, which is what
    populates ``Location.function``; ``function_count`` is how many the package
    contributed in total. One record per package, not per function — 548
    ``crypto/tls`` records would drown the evidence list to say one thing.
    """

    package: str
    registry_ref: str
    kind: GoCryptoKind
    operation: str
    function: str
    function_count: int
    offset: int
    address: int | None = None
    """Entry address of :attr:`function`, when ``functab`` yielded absolute
    addresses. ``None`` when the index could not be built, or when it produced
    only text-relative offsets — reporting a relative offset in a field that
    reads as an address is worse than reporting nothing."""


def _plausible_name_table(data: bytes, start: int, end: int) -> bool:
    """The check that separates a real ``funcnametab`` from a misparsed header.

    A correct table begins immediately with NUL-terminated printable ASCII
    symbol names. The classic misparse reads the reserved ``textStart`` slot as
    ``funcnameOffset``, giving a virtual address; that either points outside
    the buffer or into arbitrary code bytes.
    """
    if not (0 < start < end <= len(data)):
        return False
    if end - start < 64:
        return False
    sample = [n for n in data[start : min(end, start + 512)].split(b"\x00") if n][:8]
    if len(sample) < 4:
        return False
    return sum(1 for n in sample if _GO_NAME.match(n)) >= len(sample) - 1


def find_pclntab(data: bytes) -> GoPclntabHeader | None:
    """Locate and decode the ``pcHeader``, or ``None`` if this is not a Go
    binary in a format we read.

    Scans for the magic rather than looking up a section: the section is
    ``.gopclntab`` on some ELF builds, ``.data.rel.ro.gopclntab`` on others,
    and on PE there is no named section at all — both binaries used to verify
    this module required a scan. Candidates are validated on
    ``pad1 == pad2 == 0``, a legal ``minLC`` and ``ptrSize``, and a plausible
    name table, so a chance four-byte match does not produce a finding.
    """
    for magic, (version, has_reserved_slot) in _FORMATS.items():
        for little_endian in (True, False):
            endian = "<" if little_endian else ">"
            needle = struct.pack(endian + "I", magic)
            search_from = 0
            while True:
                offset = data.find(needle, search_from)
                if offset < 0:
                    break
                search_from = offset + 1
                header = _decode_header(
                    data, offset, endian, little_endian, version, has_reserved_slot
                )
                if header is not None:
                    return header
    return _find_go12_pclntab(data)


_GO12_VERSION = "go1.2-1.15"


def _find_go12_pclntab(data: bytes) -> GoPclntabHeader | None:
    """The go1.2-go1.15 layout, which carries no name-table offset at all.

    `pcHeader` is just magic, pad, pad, minLC, ptrSize and `nfunctab`;
    `functab` follows immediately as {entry uintptr, funcoff uintptr} pairs
    with absolute addresses, and each `_func`'s `nameoff` is relative to the
    table start rather than to a separate `funcnametab`. A magic match is only
    accepted once the whole function table walks cleanly, names included,
    since four bytes alone prove nothing.
    """
    for little_endian in (True, False):
        endian = "<" if little_endian else ">"
        needle = struct.pack(endian + "I", _GO12_MAGIC)
        search_from = 0
        while (offset := data.find(needle, search_from)) >= 0:
            search_from = offset + 1
            if offset + 8 > len(data):
                break
            pad1, pad2, min_lc, ptr_size = data[offset + 4 : offset + 8]
            if pad1 or pad2 or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
                continue
            word = "Q" if ptr_size == 8 else "I"
            try:
                nfunc = struct.unpack_from(endian + word, data, offset + 8)[0]
            except struct.error:
                continue
            header = GoPclntabHeader(
                offset=offset,
                go_version=_GO12_VERSION,
                ptr_size=ptr_size,
                little_endian=little_endian,
                nfunc=nfunc,
                funcname_start=offset,  # nameoff is relative to the table start
                funcname_end=len(data),
                pcln_offset=8 + ptr_size,
                text_start=None,
            )
            index = build_function_index(data, header)
            if index is not None and _names_look_real(index.functions):
                return header
    return None


def _names_look_real(functions: tuple[GoFunction, ...]) -> bool:
    """A walk can "succeed" over the wrong bytes, so the names must read as
    names: no control characters, and nearly all printable ASCII. Not all —
    go1.15 marks local types with a UTF-8 middle dot (`net.dialResult·1`)."""
    if any(ch < " " for f in functions for ch in f.name):
        return False
    ascii_names = sum(1 for f in functions if "�" not in f.name)
    return ascii_names >= 0.99 * len(functions)


def _decode_header(
    data: bytes,
    offset: int,
    endian: str,
    little_endian: bool,
    version: str,
    has_reserved_slot: bool,
) -> GoPclntabHeader | None:
    if offset + 8 > len(data):
        return None
    pad1, pad2, min_lc, ptr_size = data[offset + 4 : offset + 8]
    if pad1 != 0 or pad2 != 0 or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
        return None

    word = "Q" if ptr_size == 8 else "I"
    cursor = offset + 8
    try:
        nfunc = struct.unpack_from(endian + word, data, cursor)[0]
        cursor += ptr_size  # nfunc
        cursor += ptr_size  # nfiles
        text_start: int | None = None
        if has_reserved_slot:
            # The slot that used to hold `textStart`. Go's own source says it
            # is "no longer stored as it requires a relocation" — but measured
            # across real 1.18, 1.19, 1.21 and 1.23 builds it still holds a
            # real base (0x401000 in every one). So: read it, treat 0 as
            # absent, and never *require* it. `build_function_index` degrades
            # to relative addresses when it is missing rather than inventing
            # one. It must not be mistaken for `funcnameOffset`; doing so is
            # the misparse this module's docstring describes.
            raw_text_start = struct.unpack_from(endian + word, data, cursor)[0]
            text_start = raw_text_start or None
            cursor += ptr_size
        funcname_offset, cu_offset = struct.unpack_from(endian + "2" + word, data, cursor)
        # filetabOffset, pctabOffset, then pclnOffset — functab's location.
        pcln_offset = struct.unpack_from(endian + "5" + word, data, cursor)[4]
    except struct.error:
        return None

    if funcname_offset > _MAX_SANE_HEADER_OFFSET or cu_offset <= funcname_offset:
        return None

    start, end = offset + funcname_offset, offset + cu_offset
    if not _plausible_name_table(data, start, end):
        return None

    return GoPclntabHeader(
        offset=offset,
        go_version=version,
        ptr_size=ptr_size,
        little_endian=little_endian,
        nfunc=nfunc,
        funcname_start=start,
        funcname_end=end,
        pcln_offset=pcln_offset,
        text_start=text_start,
    )


# `functab` entry shape, and where `nameOff` sits inside the `_func` record it
# points at. Both changed at go1.18, and both were verified against real
# binaries from every supported release (see
# `tests/_internal/native/test_go_pclntab_corpus.py`) rather than taken from
# the runtime source alone:
#
#   go1.16/1.17  functab = {entry uintptr, funcoff uintptr}  -- absolute address
#                _func   = {entry uintptr, nameoff int32, ...}
#   go1.18+      functab = {entryoff uint32, funcoff uint32} -- relative to textStart
#                _func   = {entryOff uint32, nameOff  int32, ...}
_MODERN_FUNCTAB = ("go1.18-1.19", "go1.20+")

# A binary with more functions than this is not a binary we are reading
# correctly. Real upper end measured: kubectl.exe at 80,224.
_MAX_PLAUSIBLE_NFUNC = 4_000_000


def build_function_index(data: bytes, header: GoPclntabHeader) -> GoFunctionIndex | None:
    """Recover every function's address and name from ``functab``.

    This is the half of ``pclntab`` that :func:`scan_go_symbols` does not need
    — names alone answer "which algorithms are here", but only addresses answer
    "which function is *this* hit in". It exists so other producers can put a
    symbol on a code address in a binary that has no symbol table.

    Returns ``None`` when ``functab`` is absent or implausible. Note the
    ``addresses_are_absolute`` flag on the result: on go1.18+ the entries are
    offsets from ``textStart``, and when a toolchain leaves that slot empty the
    addresses stay relative rather than being guessed at.
    """
    if header.nfunc <= 0 or header.nfunc > _MAX_PLAUSIBLE_NFUNC:
        return None

    endian = "<" if header.little_endian else ">"
    modern = header.go_version in _MODERN_FUNCTAB
    word = "Q" if header.ptr_size == 8 else "I"

    entry_format = endian + ("2I" if modern else "2" + word)
    entry_size = 8 if modern else 2 * header.ptr_size
    name_offset_within_func = 4 if modern else header.ptr_size

    base = header.offset + header.pcln_offset
    # `funcoff` is relative to `functab` since go1.16, but to the table start
    # (the header) before it.
    func_base = header.offset if header.go_version == _GO12_VERSION else base
    # `functab` holds nfunc+1 entries; the trailing one is a sentinel marking
    # the end of the text segment, which is what bounds the last function.
    if base + (header.nfunc + 1) * entry_size > len(data):
        return None

    text_base = header.text_start if modern else 0
    absolute = not modern or header.text_start is not None

    functions: list[GoFunction] = []
    try:
        for index in range(header.nfunc):
            entry_off, func_off = struct.unpack_from(entry_format, data, base + index * entry_size)
            name_off = struct.unpack_from(
                endian + "i", data, func_base + func_off + name_offset_within_func
            )[0]
            name = _read_name(data, header, name_off)
            if name is None:
                return None
            functions.append(GoFunction(address=(text_base or 0) + entry_off, name=name))
        sentinel = struct.unpack_from(entry_format, data, base + header.nfunc * entry_size)[0]
    except struct.error:
        return None

    if not functions:
        return None
    # Ascending order is a format guarantee the runtime's own PC lookup relies
    # on. Asserting it here rather than sorting: if it does not hold, we have
    # misread the table, and quietly sorting would hide that.
    if any(b.address < a.address for a, b in itertools.pairwise(functions)):
        return None

    return GoFunctionIndex(
        functions=tuple(functions),
        addresses_are_absolute=absolute,
        text_end=(text_base or 0) + sentinel,
        addresses=tuple(function.address for function in functions),
    )


def _read_name(data: bytes, header: GoPclntabHeader, name_off: int) -> str | None:
    """One NUL-terminated name from ``funcnametab``, bounds-checked.

    A wrong ``nameOff`` is the symptom of a misread ``_func``, so an
    out-of-region offset fails the whole index rather than yielding a
    plausible-looking wrong name for one function.
    """
    start = header.funcname_start + name_off
    if not (header.funcname_start <= start < header.funcname_end):
        return None
    end = data.find(b"\x00", start, header.funcname_end)
    if end < 0:
        return None
    return data[start:end].decode("ascii", "replace")


def iter_function_names(data: bytes, header: GoPclntabHeader) -> list[str]:
    """Every name in ``funcnametab``, in table order.

    Since Go 1.16 the table is a flat concatenation of NUL-terminated strings
    addressed by byte offset, so reading it end to end needs no per-function
    record walk. Bounded by ``cu_offset``, so it never runs past the region.
    """
    if header.go_version == _GO12_VERSION:
        # Before 1.16 names are interleaved with other tables: walk `functab`.
        index = build_function_index(data, header)
        return [] if index is None else [f.name for f in index.functions]
    blob = data[header.funcname_start : header.funcname_end]
    return [name.decode("ascii", "replace") for name in blob.split(b"\x00") if name]


def _package_of(name: str) -> str | None:
    """The mapped package a function name belongs to, or ``None``.

    Matches on a package-path prefix followed by ``.``, so
    ``crypto/ed25519.Sign`` matches ``crypto/ed25519`` but
    ``crypto/ed25519internal.Foo`` does not. Longest path wins, so
    ``crypto/internal/fips140/mlkem`` is not swallowed by a shorter prefix.
    """
    candidate = _VENDOR.sub("", name)
    best: str | None = None
    for package in _PACKAGES:
        if candidate.startswith(package + ".") and (best is None or len(package) > len(best)):
            best = package
    return best


def _function_of(name: str) -> str | None:
    """The `_FUNCTIONS` key a function name is, or sits under (a closure or
    method: `crypto/tls.prf12.func1`), or None."""
    candidate = _VENDOR.sub("", name)
    for key in _FUNCTIONS:
        if candidate == key or candidate.startswith(key + "."):
            return key
    return None


def scan_go_symbols(data: bytes) -> tuple[GoSymbolHit, ...]:
    """Recover Go function names and report the crypto packages among them.

    One hit per package. Returns empty for non-Go input and for Go binaries
    whose ``pclntab`` has been stripped or scrambled (``garble``) — the caller
    distinguishes those two cases via :func:`find_pclntab`, since "not Go" and
    "Go, but obfuscated" are different coverage claims.
    """
    header = find_pclntab(data)
    if header is None:
        return ()

    first_seen: dict[str, str] = {}
    counts: dict[str, int] = {}
    for name in iter_function_names(data, header):
        for key in (_package_of(name), _function_of(name)):
            if key is None:
                continue
            counts[key] = counts.get(key, 0) + 1
            first_seen.setdefault(key, name)

    # Names alone answer "which algorithms are here"; the index is what puts an
    # address on them. It is optional on purpose — a binary whose `functab` we
    # cannot read should still report its packages, just without addresses.
    index = build_function_index(data, header)
    addresses: dict[str, int] = {}
    if index is not None and index.addresses_are_absolute:
        wanted = set(first_seen.values())
        for function in index.functions:
            if function.name in wanted:
                addresses.setdefault(function.name, function.address)

    hits = []
    for key in sorted(counts):
        # A key is a package path, or (for _FUNCTIONS) a function under one.
        # A function key stays whole in `package` (`crypto/tls.prf12`), so it
        # never collides with the package-level hit for the same package.
        meta = _PACKAGES.get(key) or _FUNCTIONS[key]
        function_name = first_seen[key]
        hits.append(
            GoSymbolHit(
                package=key,
                registry_ref=meta.registry_ref,
                kind=meta.kind,
                operation=meta.operation,
                function=function_name,
                function_count=counts[key],
                offset=header.offset,
                address=addresses.get(function_name),
            )
        )
    return tuple(hits)


def is_go_binary(data: bytes) -> bool:
    """True when Go build metadata is present, whether or not ``pclntab``
    parsed. Lets the caller tell "not a Go binary" from "a Go binary whose
    symbol table we could not read" — the second is a coverage gap worth
    reporting, the first is not."""
    if find_pclntab(data) is not None:
        return True
    if struct.pack("<I", _GO12_MAGIC) in data or struct.pack(">I", _GO12_MAGIC) in data:
        return True
    return b"\xff Go buildinf:" in data or b"go.buildid" in data or b"go:buildid" in data
