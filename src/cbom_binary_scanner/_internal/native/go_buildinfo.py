"""Go ``buildinfo``: exact dependency versions, and the crypto policy a binary
was built with (see ``docs/research/0003-go-buildinfo-and-godebug.md``).

Every Go binary embeds the output of ``go version -m``: the toolchain version,
the main module, each dependency with its exact version, and the build
settings. Two things in there are evidence nothing else in the scanner can
produce.

**Exact dependency versions.** M5's composition fingerprinting has to *infer* a
version from banner strings and symbol sets, which is why
``LIBRARY_PRESENCE_VERSION_UNKNOWN`` exists. Here the artifact simply states
it: ``github.com/cespare/xxhash/v2 v2.3.0``. Measured on ``kubectl.exe``: 83
dependencies.

**The crypto defaults the build disabled.** ``DefaultGODEBUG`` records the
compatibility settings compiled in. Decoded against Go's own ``godebug.md``,
``docker.exe`` ships with post-quantum key exchange **off** (``tlsmlkem=0``),
3DES and RSA key exchange **restored**, TLS 1.0 accepted as a server, and
sub-1024-bit RSA keys allowed. For a migration-assurance product that is close
to the ideal finding, and it is a fact read off the artifact rather than
inferred from constants — the same confidence class as M4's parsed certificate
fields.

**Polarity is per-setting, never per-digit.** ``tls3des=1`` weakens;
``x509rsacrt=0`` also weakens; ``x509usepolicies=0`` weakens. Reading the digit
without the table inverts the meaning of every setting whose secure default is
``1``. Hence :data:`_GODEBUG_SETTINGS`, keyed on name, each entry citing the Go
release that changed the default.

**What the finding actually says.** The toolchain sets these defaults from the
main module's ``go`` directive in ``go.mod``, so the honest claim is "this
build's defaults were pinned to older, weaker behaviour" — usually an old ``go``
directive rather than a deliberate re-enable. The evidence is the same either
way; the wording must not editorialise about intent.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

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
    """How the version and module strings are stored.

    ``POINTER`` (Go < 1.18) holds *virtual addresses* of the two strings, so
    following them needs ELF program headers or PE sections to map an address
    to a file offset. Out of scope — see the module dossier — which makes a
    pointer-encoded binary a reported gap rather than a silent nil.
    """

    INLINE = "inline"
    POINTER = "pointer"


class GoDebugImpact(Enum):
    """Which direction a non-default setting moves the binary."""

    WEAKENS = "weakens"
    STRENGTHENS = "strengthens"


class GoDebugSurface(Enum):
    """How a setting should be reported.

    Declared per setting rather than inferred from the name, because the
    inference is wrong often enough to matter: `tlsmlkem=0` says an algorithm
    is *absent*, so emitting an `ml-kem` asset for it would invert the finding,
    while `tls3des=1` says one is *present*.
    """

    TLS_CONFIG = "tls_config"
    """A TLS protocol/cipher-policy fact — the same shape M4 emits from
    `java.security` and `openssl.cnf`, from a different surface."""

    WEAK_ALGORITHM = "weak_algorithm"
    """Re-enables a weak algorithm, so the algorithm really is reachable —
    an algorithm-presence claim, and an asset in its own right.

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


# Only crypto-relevant settings. The GODEBUG namespace is large and mostly
# unrelated (`asynctimerchan`, `httpmuxgo121`, `winsymlink`), and an
# unrecognised setting is ignored rather than guessed at.
#
# Every entry is from `doc/godebug.md`. Do not add one from inference.
_GODEBUG_SETTINGS: dict[str, _GoDebugSetting] = {
    "tlsmlkem": _GoDebugSetting(
        secure_value="1",
        weak_meaning="post-quantum key exchange (X25519MLKEM768) disabled",
        changed_in="go1.24",
        surface=GoDebugSurface.DISABLED_ALGORITHM,
        algorithm="ml-kem",
    ),
    "tlskyber": _GoDebugSetting(
        secure_value="1",
        weak_meaning="experimental post-quantum key exchange (X25519Kyber768Draft00) disabled",
        changed_in="go1.23",
        surface=GoDebugSurface.DISABLED_ALGORITHM,
        algorithm="ml-kem",
        removed_in="go1.24",
    ),
    "tls3des": _GoDebugSetting(
        secure_value="0",
        weak_meaning="3DES cipher suites restored to the default set",
        changed_in="go1.23",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="3des",
        removed_in="go1.27",
    ),
    "tlsrsakex": _GoDebugSetting(
        secure_value="0",
        weak_meaning="RSA key-exchange cipher suites restored — no forward secrecy",
        changed_in="go1.22",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="rsa",
        removed_in="go1.27",
    ),
    "tls10server": _GoDebugSetting(
        secure_value="0",
        weak_meaning="TLS 1.0 accepted as a server",
        changed_in="go1.22",
        surface=GoDebugSurface.TLS_CONFIG,
        tls_version="1.0",
        removed_in="go1.27",
    ),
    "tlsunsafeekm": _GoDebugSetting(
        secure_value="0",
        weak_meaning=("ExportKeyingMaterial permitted without TLS 1.3 or Extended Master Secret"),
        changed_in="go1.22",
        surface=GoDebugSurface.TLS_CONFIG,
        removed_in="go1.27",
    ),
    "tlssha1": _GoDebugSetting(
        secure_value="0",
        weak_meaning="SHA-1 signature algorithms restored in TLS 1.2",
        changed_in="go1.25",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="sha-1",
    ),
    "rsa1024min": _GoDebugSetting(
        secure_value="1",
        weak_meaning="RSA keys shorter than 1024 bits accepted",
        changed_in="go1.24",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="rsa",
    ),
    "x509sha1": _GoDebugSetting(
        secure_value="0",
        weak_meaning="SHA-1 certificate signatures accepted",
        changed_in="go1.18",
        surface=GoDebugSurface.WEAK_ALGORITHM,
        algorithm="sha-1",
        removed_in="go1.24",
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
        """Whether this module is a cryptographic dependency.

        A allow-list rather than a keyword match: `github.com/…/cryptorand`
        is a random-number helper and `…/encrypted-config` is configuration
        handling, and neither is a crypto library. Guessing from the name
        would put both in the CBOM.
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


def _read_inline_string(data: bytes, position: int) -> tuple[bytes, int] | None:
    header = _read_uvarint(data, position)
    if header is None:
        return None
    length, start = header
    if start + length > len(data):
        return None
    return data[start : start + length], start + length


def _find_magic(data: bytes) -> int:
    """First **16-byte-aligned** occurrence of the magic, or -1.

    Alignment is the filter that makes a 14-byte needle safe: the literal
    appears in Go's own compiler test data, and the stdlib reader skips
    unaligned hits and keeps searching rather than failing.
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
    """Remove ``cmd/go``'s 16-byte wrappers, validating exactly as the stdlib
    does. A block that fails this check was not written by the module loader,
    so we refuse it rather than parsing whatever is there."""
    if len(module_data) < _MIN_SENTINELLED_LENGTH:
        return None
    if module_data[-_SENTINEL_WIDTH - 1 : -_SENTINEL_WIDTH] != b"\n":
        return None
    return module_data[_SENTINEL_WIDTH:-_SENTINEL_WIDTH]


def _parse_modules(block: str) -> tuple[GoModule | None, tuple[GoModule, ...]]:
    """`go version -m`'s tab-separated lines.

    Shapes that matter: ``path\\t<import path>``, ``mod\\t<path>\\t<version>``
    for the main module, ``dep\\t<path>\\t<version>`` per dependency, and
    ``=>\\t...`` continuation lines for a replaced module. A replacement names
    what is *actually linked in*, so it supersedes the ``dep`` line it follows
    — reporting the replaced-away version would name a dependency the binary
    does not contain.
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
    """Decode ``DefaultGODEBUG`` against the cited table.

    Returns only settings that differ from the secure default, plus the
    ``fips140`` mode when it is on. Unrecognised settings are dropped: the
    namespace is mostly unrelated to crypto, and inventing a meaning for one is
    how a wrong finding gets shipped with confidence.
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
                )
            )

    findings.sort(key=lambda finding: finding.setting)
    return tuple(findings), fips_mode


def read_build_info(data: bytes) -> GoBuildInfo | None:
    """Parse the embedded ``go version -m`` blob, or ``None`` if absent.

    A pointer-encoded (Go < 1.18) binary returns a record with ``toolchain``
    and ``dependencies`` empty and ``dependencies_recorded`` false — the
    encoding is reported so the caller can raise an honest coverage flag
    instead of treating an unreadable build as one with nothing in it.
    """
    offset = _find_magic(data)
    if offset < 0 or offset + _HEADER_SIZE > len(data):
        return None

    ptr_size = data[offset + _PTR_SIZE_OFFSET]
    flags = data[offset + _FLAGS_OFFSET]
    if ptr_size not in (4, 8):
        return None

    little_endian = not flags & _FLAG_BIG_ENDIAN
    if not flags & _FLAG_VERSION_INLINE:
        return GoBuildInfo(
            offset=offset,
            encoding=GoBuildInfoEncoding.POINTER,
            ptr_size=ptr_size,
            little_endian=little_endian,
            toolchain=None,
            main_module=None,
            dependencies=(),
            godebug=(),
            fips_mode=None,
            dependencies_recorded=False,
        )

    version_read = _read_inline_string(data, offset + _HEADER_SIZE)
    if version_read is None:
        return None
    raw_version, next_position = version_read
    module_read = _read_inline_string(data, next_position)
    if module_read is None:
        return None
    raw_modules, _ = module_read

    stripped = _strip_sentinels(raw_modules)
    block = "" if stripped is None else stripped.decode("utf-8", "replace")
    main_module, dependencies = _parse_modules(block)
    godebug, fips_mode = _parse_godebug(block)

    return GoBuildInfo(
        offset=offset,
        encoding=GoBuildInfoEncoding.INLINE,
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
