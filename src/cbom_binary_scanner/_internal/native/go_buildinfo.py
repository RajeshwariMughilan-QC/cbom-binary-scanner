"""Go `buildinfo`: dependency versions and build crypto policy (dossier 0003).

Every Go binary embeds `go version -m` output: toolchain, main module,
dependencies with versions, and build settings.

- Exact dependency versions, where M5 can only infer them
  (`kubectl.exe`: 83 dependencies).
- `DefaultGODEBUG` crypto defaults. E.g. `docker.exe` has `tlsmlkem=0`
  (no PQ key exchange), 3DES and RSA key exchange re-enabled, TLS 1.0 as
  server, small RSA keys allowed. These are facts read from the artifact.

Polarity is per setting (`tls3des=1` weakens; `x509rsacrt=0` weakens), so
`_GODEBUG_SETTINGS` is keyed by name and cites the Go release for each default.

These defaults usually come from an old `go` directive in `go.mod`, so
findings state the setting, not intent.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal

_MAGIC = b"\xff Go buildinf:"
# The magic is 16-byte aligned. This is load-bearing, not cosmetic: the byte
# string occurs in compiler test data, and the stdlib's own reader skips
# unaligned occurrences and keeps looking.
_ALIGN = 16
_HEADER_SIZE = 32
_PTR_SIZE_OFFSET = 14
_FLAGS_OFFSET = 15

_FLAG_BIG_ENDIAN = 0x1
_FLAG_VERSION_INLINE = 0x2

# Module info is wrapped in 16-byte sentinels written by cmd/go; the stdlib
# validates exactly this way before stripping them.
_SENTINEL_WIDTH = 16
_MIN_SENTINELLED_LENGTH = 33

# A varint longer than this is a misparse, not a very long string.
_MAX_VARINT_BYTES = 10
_MAX_STRING_LENGTH = 16 * 1024 * 1024


class GoBuildInfoEncoding(Enum):
    """How version and module strings are stored.

    `POINTER` (Go < 1.18) stores virtual addresses, mapped through ELF segments
    or PE sections as Go's `debug/buildinfo` does. If unmappable (Mach-O, bad
    header), the record says so.
    """

    INLINE = "inline"
    POINTER = "pointer"


class GoDebugImpact(Enum):
    """Which direction a non-default setting moves the binary."""

    WEAKENS = "weakens"
    STRENGTHENS = "strengthens"


class GoDebugSurface(Enum):
    """How a setting is reported, declared per setting.

    `tlsmlkem=0` means an algorithm is absent; `tls3des=1` means one is present.
    """

    TLS_CONFIG = "tls_config"
    """A TLS protocol/cipher-policy fact — the same shape M4 emits from
    `java.security` and `openssl.cnf`, from a different surface."""

    WEAK_ALGORITHM = "weak_algorithm"
    """Re-enables a weak algorithm. Where the code the setting governs is
    linked, the algorithm really is reachable — an algorithm-presence claim,
    and an asset in its own right; where it is not, the setting is policy with
    nothing to apply to, and stays a note.

    Only ever the *enabling* direction. A setting that switches a strong
    algorithm off (`tlsmlkem=0`) is an absence claim and stays TLS_CONFIG;
    minting an `ml-kem` asset from it would report the opposite of the truth."""

    DISABLED_ALGORITHM = "disabled_algorithm"
    """Switches a strong algorithm **off**. An absence claim: it must never
    mint an asset for the algorithm it disabled, and it is reported through
    `ProtocolConfig.disabled_features`, which exists for exactly this."""

    NOTE_ONLY = "note_only"
    """Real, but not an algorithm or protocol claim (certificate parsing
    strictness, RNG seeding). Carried in the coverage detail so it is not lost,
    and not forced into a hypothesis shape it does not fit."""


@dataclass(frozen=True)
class _GoDebugSetting:
    secure_value: str
    """The value representing current, stronger behaviour."""

    weak_meaning: str
    """What the *insecure* value means, in CBOM terms."""

    changed_in: str
    """The Go release that made the secure value the default — the citation
    that makes the polarity arguable rather than asserted."""

    surface: GoDebugSurface = GoDebugSurface.NOTE_ONLY
    algorithm: str | None = None
    """Registry ref for WEAK_ALGORITHM, or the suite family for a TLS_CONFIG
    setting that names one."""

    tls_version: str | None = None
    """Set when the setting re-enables a specific protocol version."""

    removed_in: str | None = None
    """Release that removes the escape hatch, where Go has announced one. A
    migration deadline, not just a weakness."""

    governs: tuple[str, ...] = ()
    """The standard-library code the setting changes the behaviour of — any one
    linked makes the setting live. A setting is stamped from the ``go.mod``
    directive whether or not that code was linked: a program that only builds a
    ``tls.Config`` still carries ``tls3des=1``, with no 3DES in it. Names are
    the functions that consult the setting or implement what it re-enables, in
    the Go source of every release the entry spans."""


# Only crypto-relevant settings. The GODEBUG namespace is large and mostly
# unrelated (`asynctimerchan`, `httpmuxgo121`, `winsymlink`), and an
# unrecognised setting is ignored rather than guessed at.
#
# Every entry is from `doc/godebug.md`. Do not add one from inference.
# `governs` names come from the `godebug.New` setting's readers in
# src/crypto (verified in go1.23.12 and go1.26.8 where the setting exists).
_GODEBUG_SETTINGS: dict[str, _GoDebugSetting] = {
    "tlsmlkem": _GoDebugSetting(
        secure_value="1",
        weak_meaning="post-quantum key exchange (X25519MLKEM768) disabled",
        changed_in="go1.24",
        surface=GoDebugSurface.DISABLED_ALGORITHM,
        algorithm="ml-kem",
        governs=("crypto/tls.defaultCurvePreferences",),  # defaults.go
    ),
    "tlskyber": _GoDebugSetting(
        secure_value="1",
        weak_meaning="experimental post-quantum key exchange (X25519Kyber768Draft00) disabled",
        changed_in="go1.23",
        surface=GoDebugSurface.DISABLED_ALGORITHM,
        algorithm="ml-kem",
        removed_in="go1.24",
        governs=("crypto/tls.defaultCurvePreferences",),  # defaults.go
    ),
    "tls3des": _GoDebugSetting(
        secure_value="0",
        weak_meaning="3DES cipher suites restored to the default set",
        changed_in="go1.23",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="3des",
        removed_in="go1.27",
        # cipher_suites.go: the 3DES suites' cipher, des.NewTripleDESCipher.
        governs=("crypto/tls.cipher3DES",),
    ),
    "tlsrsakex": _GoDebugSetting(
        secure_value="0",
        weak_meaning="RSA key-exchange cipher suites restored — no forward secrecy",
        changed_in="go1.22",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="rsa",
        removed_in="go1.27",
        governs=("crypto/tls.rsaKeyAgreement",),  # key_agreement.go
    ),
    "tls10server": _GoDebugSetting(
        secure_value="0",
        weak_meaning="TLS 1.0 accepted as a server",
        changed_in="go1.22",
        surface=GoDebugSurface.TLS_CONFIG,
        tls_version="1.0",
        removed_in="go1.27",
        governs=("crypto/tls.Conn.readClientHello",),  # handshake_server.go
    ),
    "tlsunsafeekm": _GoDebugSetting(
        secure_value="0",
        weak_meaning=("ExportKeyingMaterial permitted without TLS 1.3 or Extended Master Secret"),
        changed_in="go1.22",
        surface=GoDebugSurface.TLS_CONFIG,
        removed_in="go1.27",
        governs=("crypto/tls.Conn.connectionStateLocked",),  # conn.go
    ),
    "tlssha1": _GoDebugSetting(
        secure_value="0",
        weak_meaning="SHA-1 signature algorithms restored in TLS 1.2",
        changed_in="go1.25",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="sha-1",
        governs=(  # handshake_client.go, handshake_server.go, key_agreement.go
            "crypto/tls.clientHandshakeState.doFullHandshake",
            "crypto/tls.serverHandshakeState.doFullHandshake",
            "crypto/tls.ecdheKeyAgreement.generateServerKeyExchange",
        ),
    ),
    "rsa1024min": _GoDebugSetting(
        secure_value="1",
        weak_meaning="RSA keys shorter than 1024 bits accepted",
        changed_in="go1.24",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="rsa",
        # rsa.go checkKeySize, which every key operation in the package runs.
        governs=("crypto/rsa",),
    ),
    "x509sha1": _GoDebugSetting(
        secure_value="0",
        weak_meaning="SHA-1 certificate signatures accepted",
        changed_in="go1.18",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="sha-1",
        removed_in="go1.24",
        governs=("crypto/x509.checkSignature",),  # x509.go
    ),
    "x509negativeserial": _GoDebugSetting(
        secure_value="0",
        weak_meaning="certificates with negative serial numbers accepted",
        changed_in="go1.23",
    ),
    "x509rsacrt": _GoDebugSetting(
        secure_value="1",
        weak_meaning="RSA CRT parameters not validated when parsing PKCS#1 private keys",
        changed_in="go1.24",
    ),
    "x509usepolicies": _GoDebugSetting(
        secure_value="1",
        weak_meaning="certificate policies taken from the legacy PolicyIdentifiers field",
        changed_in="go1.24",
    ),
    "x509sha256skid": _GoDebugSetting(
        secure_value="1",
        weak_meaning="SHA-1 used to fill a missing SubjectKeyId",
        changed_in="go1.25",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="sha-1",
        governs=("crypto/x509.CreateCertificate",),  # x509.go
    ),
    "randseednop": _GoDebugSetting(
        secure_value="1",
        weak_meaning="math/rand.Seed restored to seeding the global generator",
        changed_in="go1.24",
    ),
}

# `fips140` is a mode, not a boolean, so it does not fit the secure/weak shape
# above — it is reported for its own sake when enabled.
_FIPS_SETTING = "fips140"


# Module paths whose presence is a cryptographic fact. A Go build lists every
# dependency, and most are not crypto -- emitting all 83 of `kubectl.exe`'s as
# crypto assets would turn a CBOM into an SBOM and bury the findings that
# matter. Matched as a path prefix, so `golang.org/x/crypto/ssh` is covered by
# its module `golang.org/x/crypto`.
_CRYPTO_MODULE_PREFIXES: tuple[str, ...] = (
    "golang.org/x/crypto",
    "github.com/go-jose/go-jose",
    "gopkg.in/square/go-jose",
    "github.com/golang-jwt/jwt",
    "github.com/dgrijalva/jwt-go",
    "github.com/cloudflare/circl",
    "github.com/google/tink/go",
    "github.com/hashicorp/vault/sdk",
    "github.com/theupdateframework/notary",
    "github.com/sigstore/sigstore",
    "software.sslmate.com/src/go-pkcs12",
    "filippo.io/edwards25519",
    "filippo.io/age",
)


@dataclass(frozen=True)
class GoModule:
    """One module from the build's dependency list, or the main module."""

    path: str
    version: str
    is_main: bool = False

    @property
    def is_crypto(self) -> bool:
        """True if this module is a known crypto dependency (allow-list, not a name match).

        Name matching would include e.g. `.../cryptorand` and `.../encrypted-config`.
        """
        return any(self.path.startswith(prefix) for prefix in _CRYPTO_MODULE_PREFIXES)


@dataclass(frozen=True)
class GoDebugFinding:
    """A crypto-relevant compatibility setting the build was pinned to."""

    setting: str
    value: str
    impact: GoDebugImpact
    meaning: str
    changed_in: str
    removed_in: str | None
    surface: GoDebugSurface
    algorithm: str | None
    tls_version: str | None
    governs: tuple[str, ...]


@dataclass(frozen=True)
class GoBuildInfo:
    offset: int
    encoding: GoBuildInfoEncoding
    ptr_size: int
    little_endian: bool
    toolchain: str | None
    """e.g. ``go1.24.7`` — pins which crypto standard library is compiled in,
    and so which stdlib advisories apply. ``None`` on pointer encoding."""

    main_module: GoModule | None
    dependencies: tuple[GoModule, ...]
    godebug: tuple[GoDebugFinding, ...]
    fips_mode: str | None
    dependencies_recorded: bool
    """``False`` when the module block was not readable at all. A vendored
    build legitimately records **zero** dependencies, and "vendored" must not
    collapse into "unparsed" — they are different claims about coverage."""


def _read_uvarint(data: bytes, position: int) -> tuple[int, int] | None:
    value = 0
    shift = 0
    for consumed in range(_MAX_VARINT_BYTES):
        if position + consumed >= len(data):
            return None
        byte = data[position + consumed]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if value > _MAX_STRING_LENGTH:
                return None
            return value, position + consumed + 1
        shift += 7
    return None


def _read_pointer_strings(
    data: bytes, offset: int, ptr_size: int, little_endian: bool
) -> tuple[bytes, bytes] | None:
    """Version and module strings from a pointer-encoded header (as Go's `readString`).

    At 16 and 16 + ptr_size are addresses of two Go string headers (data, length)."""
    from cbom_binary_scanner._internal.native.binary_image import read_image

    image = read_image(data)
    if image is None:
        return None
    order: Literal["little", "big"] = "little" if little_endian else "big"

    def word(at: int) -> int:
        return int.from_bytes(data[at : at + ptr_size], order)

    def string_at(address: int) -> bytes | None:
        header = image.address_to_offset(address, 2 * ptr_size)
        if header is None:
            return None
        start, length = word(header), word(header + ptr_size)
        at = image.address_to_offset(start, length) if length else None
        return None if at is None else data[at : at + length]

    version = string_at(word(offset + 16))
    modules = string_at(word(offset + 16 + ptr_size))
    if not version:
        return None
    return version, modules or b""


def _read_inline_string(data: bytes, position: int) -> tuple[bytes, int] | None:
    header = _read_uvarint(data, position)
    if header is None:
        return None
    length, start = header
    if start + length > len(data):
        return None
    return data[start : start + length], start + length


def _find_magic(data: bytes) -> int:
    """Offset of the first 16-byte-aligned magic, or -1.

    Alignment filters the copy in Go's own test data, as the stdlib reader does.
    """
    position = 0
    while True:
        found = data.find(_MAGIC, position)
        if found < 0:
            return -1
        if found % _ALIGN == 0:
            return found
        position = found + 1


def _strip_sentinels(module_data: bytes) -> bytes | None:
    """Remove `cmd/go`'s 16-byte wrappers, validated as the stdlib does; reject otherwise."""
    if len(module_data) < _MIN_SENTINELLED_LENGTH:
        return None
    if module_data[-_SENTINEL_WIDTH - 1 : -_SENTINEL_WIDTH] != b"\n":
        return None
    return module_data[_SENTINEL_WIDTH:-_SENTINEL_WIDTH]


def _parse_modules(block: str) -> tuple[GoModule | None, tuple[GoModule, ...]]:
    """Parse `go version -m` lines.

    `path\\t<import path>`, `mod\\t<path>\\t<version>` (main), `dep\\t<path>\\t<version>`,
    and `=>\\t...` replacements. A replacement supersedes the `dep` line before it,
    because it is what is actually linked.
    """
    main_module: GoModule | None = None
    dependencies: list[GoModule] = []

    for line in block.split("\n"):
        fields = line.split("\t")
        kind = fields[0]
        if kind == "mod" and len(fields) >= 3:
            main_module = GoModule(path=fields[1], version=fields[2], is_main=True)
        elif kind == "dep" and len(fields) >= 3:
            dependencies.append(GoModule(path=fields[1], version=fields[2]))
        elif kind == "=>" and len(fields) >= 3 and dependencies:
            dependencies[-1] = GoModule(path=fields[1], version=fields[2])

    return main_module, tuple(dependencies)


def _parse_godebug(block: str) -> tuple[tuple[GoDebugFinding, ...], str | None]:
    """Decode `DefaultGODEBUG` against the table.

    Returns settings that differ from the secure default, plus `fips140` if on.
    Unknown settings are dropped.
    """
    findings: list[GoDebugFinding] = []
    fips_mode: str | None = None

    for line in block.split("\n"):
        fields = line.split("\t")
        if fields[0] != "build" or len(fields) < 2:
            continue
        key, separator, raw = fields[1].partition("=")
        if not separator or key != "DefaultGODEBUG":
            continue
        for item in raw.split(","):
            name, has_value, value = item.partition("=")
            if not has_value:
                continue
            name, value = name.strip(), value.strip()
            if name == _FIPS_SETTING:
                if value != "off":
                    fips_mode = value
                continue
            setting = _GODEBUG_SETTINGS.get(name)
            if setting is None or value == setting.secure_value:
                continue
            findings.append(
                GoDebugFinding(
                    setting=name,
                    value=value,
                    impact=GoDebugImpact.WEAKENS,
                    meaning=setting.weak_meaning,
                    changed_in=setting.changed_in,
                    removed_in=setting.removed_in,
                    surface=setting.surface,
                    algorithm=setting.algorithm,
                    tls_version=setting.tls_version,
                    governs=setting.governs,
                )
            )

    findings.sort(key=lambda finding: finding.setting)
    return tuple(findings), fips_mode


def read_build_info(data: bytes) -> GoBuildInfo | None:
    """Parse the embedded `go version -m` data, or `None` if absent.

    A Go < 1.18 binary with unmappable addresses returns empty `toolchain` and
    `dependencies` and `dependencies_recorded=False`, so the caller can flag it.
    """
    offset = _find_magic(data)
    if offset < 0 or offset + _HEADER_SIZE > len(data):
        return None

    ptr_size = data[offset + _PTR_SIZE_OFFSET]
    flags = data[offset + _FLAGS_OFFSET]
    if ptr_size not in (4, 8):
        return None

    little_endian = not flags & _FLAG_BIG_ENDIAN
    encoding = GoBuildInfoEncoding.INLINE
    if flags & _FLAG_VERSION_INLINE:
        version_read = _read_inline_string(data, offset + _HEADER_SIZE)
        if version_read is None:
            return None
        raw_version, next_position = version_read
        module_read = _read_inline_string(data, next_position)
        if module_read is None:
            return None
        raw_modules, _ = module_read
    else:
        encoding = GoBuildInfoEncoding.POINTER
        strings = _read_pointer_strings(data, offset, ptr_size, little_endian)
        if strings is None:
            # Addresses this reader cannot map (a format the image model does
            # not read, or a damaged header): the gap is reported, not hidden.
            return GoBuildInfo(
                offset=offset,
                encoding=encoding,
                ptr_size=ptr_size,
                little_endian=little_endian,
                toolchain=None,
                main_module=None,
                dependencies=(),
                godebug=(),
                fips_mode=None,
                dependencies_recorded=False,
            )
        raw_version, raw_modules = strings

    stripped = _strip_sentinels(raw_modules)
    block = "" if stripped is None else stripped.decode("utf-8", "replace")
    main_module, dependencies = _parse_modules(block)
    godebug, fips_mode = _parse_godebug(block)

    return GoBuildInfo(
        offset=offset,
        encoding=encoding,
        ptr_size=ptr_size,
        little_endian=little_endian,
        toolchain=raw_version.decode("ascii", "replace") or None,
        main_module=main_module,
        dependencies=dependencies,
        godebug=godebug,
        fips_mode=fips_mode,
        # A vendored build records zero dependencies and that is a real answer;
        # only a module block we could not read at all is a coverage gap.
        dependencies_recorded=stripped is not None,
    )
