"""What a TLS server configuration says, and what is wrong with it — shared by the nginx,
Apache httpd and HAProxy parsers (M4, dossier 0009).

Three things come out of a configuration, and each is sourced:

1. **Enabled protocol versions**, and which of them are prohibited. SSLv2 (RFC 6176), SSLv3
   (RFC 7568), TLS 1.0 and TLS 1.1 (RFC 8996) each have an IETF document saying the version
   MUST NOT be used; every other version is left alone. `tests/` asserts that none of them is
   permitted at any level of Mozilla's server-side TLS guidelines, a second, independent
   source for the same set.
2. **The cipher list**, in OpenSSL syntax: explicit suite names are resolved against the
   vendored suite table (`x1/ciphersuites.py`, OpenSSL / GnuTLS / IANA spellings), `!x` and
   `-x` are *exclusions* (recorded as disabled, never as enabled), and the handful of keywords
   that select known-weak algorithms (RC4, DES, 3DES, MD5, NULL, aNULL, EXPORT) are expanded
   against the same table. A weak *suite* is named with the reason, taken from ssh-audit's
   vendored failure text (RC4, DES, 3DES, MD5, plaintext) or the suite table's own
   `insecure` rating. A keyword this module does not understand selects nothing: it is never
   guessed into a suite list.
3. **Diffie-Hellman parameters.** A `dhparam` file that is present in the scan is read, and a
   prime shorter than Mozilla's guideline minimum (`dh_param_size`, vendored, currently 2048)
   is flagged. A file that is not there is not guessed at.

Nothing is claimed that the file does not state: an absent `ssl_protocols` means no protocol
finding, not "the default".
"""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cache

from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm
from cbom_binary_scanner._internal.x1.ciphersuites import decompose, lookup
from cbom_binary_scanner._internal.x1.ciphersuites_generated import ALL_CIPHER_SUITES
from cbom_binary_scanner._internal.x1.curves_generated import CURVES_BY_NAME
from cbom_binary_scanner._internal.x1.network_policy_generated import (
    MOZILLA_GUIDELINES_VERSION,
    MOZILLA_MIN_DH_BITS,
    SSH_FAILURE_TEXT,
)

# Canonical version names. TLS versions are "1.0".."1.3" (the CycloneDX `version` examples);
# the SSL versions have no such form, so they keep their own names.
ALL_TLS_VERSIONS: tuple[str, ...] = ("SSLv2", "SSLv3", "1.0", "1.1", "1.2", "1.3")

_VERSION_ALIASES = {
    "sslv2": "SSLv2",
    "sslv3": "SSLv3",
    "tlsv1": "1.0",
    "tlsv1.0": "1.0",
    "tls1": "1.0",
    "tls1.0": "1.0",
    "tlsv10": "1.0",
    "tlsv1.1": "1.1",
    "tls1.1": "1.1",
    "tlsv11": "1.1",
    "tlsv1.2": "1.2",
    "tls1.2": "1.2",
    "tlsv12": "1.2",
    "tlsv1.3": "1.3",
    "tls1.3": "1.3",
    "tlsv13": "1.3",
}

# Versions an IETF document prohibits, and which one.
_PROHIBITED = {
    "SSLv2": "RFC 6176",
    "SSLv3": "RFC 7568",
    "1.0": "RFC 8996",
    "1.1": "RFC 8996",
}

_MAX_TOKENS = 4096  # a hostile one-line cipher string cannot make parsing quadratic


def normalize_tls_version(token: str) -> str | None:
    """`TLSv1.2` / `tls1_2` / `TLSv12` -> `1.2`; `None` for anything that is not a version."""
    return _VERSION_ALIASES.get(token.strip().lower().replace("_", "."))


def version_label(version: str) -> str:
    return version if version.startswith("SSL") else f"TLSv{version}"


def protocol_weakness(version: str) -> str | None:
    rfc = _PROHIBITED.get(version)
    if rfc is None:
        return None
    return f"protocol:{version_label(version)} ({rfc} says it MUST NOT be used)"


@dataclass(frozen=True)
class ServerConfigResult:
    """What one server-configuration parser found, and what stopped it from finding more."""

    findings: tuple[ProtocolConfig | SpecificAlgorithm, ...]
    problems: tuple[str, ...] = ()  # includes refused, missing, cut or too large
    limit_hit: bool = False  # a depth / count limit ended the parse early


# --------------------------------------------------------------------------- cipher lists


@dataclass(frozen=True)
class CipherList:
    """An OpenSSL cipher string, taken apart."""

    explicit: tuple[str, ...] = ()  # suite names the table resolves
    unrecognized: tuple[str, ...] = ()  # neither a known suite nor a known keyword
    excluded: tuple[str, ...] = ()  # `!x` and `-x`: turned off, not on
    keywords: tuple[str, ...] = ()  # `HIGH`, `ECDHE+AESGCM`, ...: a selection, not a suite
    options: tuple[str, ...] = ()  # `@STRENGTH`, `@SECLEVEL=1`


# Keywords that name a *group* of suites. Everything not here and not a suite is
# "unrecognized"; the set exists so that `HIGH` is not reported as an unknown suite.
_GROUP_KEYWORDS = frozenset(
    {
        "ALL",
        "COMPLEMENTOFALL",
        "COMPLEMENTOFDEFAULT",
        "DEFAULT",
        "HIGH",
        "MEDIUM",
        "LOW",
        "FIPS",
        "RSA",
        "kRSA",
        "aRSA",
        "DH",
        "DHE",
        "EDH",
        "kDHE",
        "kEDH",
        "ECDH",
        "ECDHE",
        "EECDH",
        "kECDHE",
        "kEECDH",
        "ECDSA",
        "aECDSA",
        "DSS",
        "aDSS",
        "AES",
        "AESGCM",
        "AESCCM",
        "AES128",
        "AES256",
        "CAMELLIA",
        "CAMELLIA128",
        "CAMELLIA256",
        "CHACHA20",
        "ARIA",
        "SEED",
        "IDEA",
        "SHA",
        "SHA1",
        "SHA256",
        "SHA384",
        "PSK",
        "kPSK",
        "SRP",
        "GOST",
        "SUITEB128",
        "SUITEB192",
        "TLSv1",
        "TLSv1.0",
        "TLSv1.2",
        "SSLv3",
        *{"RC4", "DES", "3DES", "MD5", "NULL", "eNULL", "aNULL", "ADH", "AECDH", "EXP", "EXPORT"},
        *{"EXPORT40", "EXPORT56", "RC2"},
    }
)
_GROUP_KEYWORDS_LOWER = {k.lower(): k for k in _GROUP_KEYWORDS}


def parse_cipher_list(value: str) -> CipherList:
    """OpenSSL `ciphers(1)` syntax: items separated by `:`, `,` or whitespace; a leading `!`
    kills a cipher permanently and `-` removes it for now (both: excluded), `+` moves it to
    the end (still enabled), `@STRENGTH` / `@SECLEVEL=n` are options. An item containing a
    `+` (`ECDHE+AESGCM`) is the intersection of two groups: a keyword."""
    explicit: list[str] = []
    unrecognized: list[str] = []
    excluded: list[str] = []
    keywords: list[str] = []
    options: list[str] = []
    for count, raw in enumerate(re.split(r"[:,\s]+", value)):
        if count >= _MAX_TOKENS:
            break
        token = raw.strip().strip("\"'")
        if not token:
            continue
        if token.startswith("@"):
            options.append(token)
            continue
        negated = token[0] in "!-"
        if negated or token.startswith("+"):
            token = token[1:]
            if not token:
                continue
        if negated:
            if token not in excluded:
                excluded.append(token)
            continue
        if lookup(token) is not None:
            explicit.append(token)
        elif "+" in token or token.lower() in _GROUP_KEYWORDS_LOWER:
            keywords.append(token)
        else:
            unrecognized.append(token)
    return CipherList(
        explicit=tuple(dict.fromkeys(explicit)),
        unrecognized=tuple(dict.fromkeys(unrecognized)),
        excluded=tuple(excluded),
        keywords=tuple(dict.fromkeys(keywords)),
        options=tuple(options),
    )


def _reasons(name: str) -> list[str]:
    """Why a resolved suite is weak, each reason with the source that says so."""
    suite = lookup(name)
    if suite is None:
        return []
    reasons: list[str] = []
    algorithms = {a.role: a.name for a in decompose(name)}
    encryption = algorithms.get("encryption", "")

    def cite(constant: str) -> str:
        return f"{SSH_FAILURE_TEXT[constant]} [ssh-audit {constant}]"

    if encryption.startswith("RC4"):
        reasons.append(cite("FAIL_RC4"))
    elif encryption.startswith("3DES"):
        reasons.append(cite("FAIL_3DES"))
    elif encryption.startswith("DES"):
        reasons.append(cite("FAIL_DES"))
    elif suite.encryption == "NULL":
        reasons.append(cite("FAIL_PLAINTEXT"))
    if algorithms.get("hash") == "MD5":
        reasons.append(cite("FAIL_MD5"))
    if not reasons and suite.security == "insecure":
        reasons.append("rated insecure by the vendored suite table")
    return reasons


def suite_weakness(name: str) -> str | None:
    reasons = _reasons(name)
    return f"cipher:{name} ({'; '.join(reasons)})" if reasons else None


@cache
def _keyword_selection() -> dict[str, tuple[str, ...]]:
    """For each weak keyword, the suites in the vendored table it selects. Defined from the
    table's own fields, so a keyword can only name suites the table lists."""
    selected: dict[str, list[str]] = {}

    def add(keyword: str, name: str) -> None:
        selected.setdefault(keyword, []).append(name)

    for suite in ALL_CIPHER_SUITES:
        encryption = (suite.encryption or "").upper()
        name = suite.openssl_name or suite.name
        if encryption.startswith("RC4"):
            add("RC4", name)
        if encryption.startswith("DES") and not encryption.startswith("DES40"):
            add("DES", name)
        if encryption.startswith("3DES"):
            add("3DES", name)
        if (suite.hash or "") == "MD5":
            add("MD5", name)
        if encryption == "NULL":
            add("NULL", name)
            add("eNULL", name)
        if (suite.authentication or "").lower() == "anon":
            add("aNULL", name)
            add("ADH", name)
        if "EXPORT" in suite.name:
            for keyword in ("EXP", "EXPORT"):
                add(keyword, name)
    return {k: tuple(v) for k, v in selected.items()}


def keyword_weakness(keyword: str) -> str | None:
    """A keyword that selects suites this scanner can name as weak, with how many."""
    canonical = _GROUP_KEYWORDS_LOWER.get(keyword.lower())
    suites = _keyword_selection().get(canonical or "", ())
    if not suites:
        return None
    return (
        f"cipher-keyword:{keyword} (enables {len(suites)} suites the vendored suite table "
        "rates insecure or that use a broken algorithm)"
    )


# ------------------------------------------------------------------------------ DH and curves


def dh_weakness(bits: int) -> str | None:
    if bits <= 0 or bits >= MOZILLA_MIN_DH_BITS:
        return None
    return (
        f"dh-params:{bits} bits (below the {MOZILLA_MIN_DH_BITS}-bit minimum of Mozilla's "
        f"server-side TLS guidelines {MOZILLA_GUIDELINES_VERSION})"
    )


_DH_PEM = re.compile(
    rb"-----BEGIN (?:X9\.42 )?DH PARAMETERS-----(.*?)-----END (?:X9\.42 )?DH PARAMETERS-----",
    re.DOTALL,
)


def read_dh_param_bits(data: bytes) -> int | None:
    """The prime's bit length from a PEM `DH PARAMETERS` file, or `None` if it is not one.

    `DHParameter ::= SEQUENCE { prime INTEGER, base INTEGER, ... }` (PKCS #3): a minimal DER
    read of the first INTEGER, bounds-checked, no dependency."""
    found = _DH_PEM.search(data[:65536])
    if found is None:
        return None
    try:
        der = base64.b64decode(b"".join(found.group(1).split()), validate=True)
    except ValueError:
        return None
    return _first_integer_bits(der)


def _der_length(der: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(der):
        return None
    first = der[pos]
    if first < 0x80:
        return first, pos + 1
    count = first & 0x7F
    if count == 0 or count > 4 or pos + 1 + count > len(der):
        return None
    return int.from_bytes(der[pos + 1 : pos + 1 + count], "big"), pos + 1 + count


def _first_integer_bits(der: bytes) -> int | None:
    if not der or der[0] != 0x30:
        return None
    outer = _der_length(der, 1)
    if outer is None:
        return None
    pos = outer[1]
    if pos >= len(der) or der[pos] != 0x02:
        return None
    inner = _der_length(der, pos + 1)
    if inner is None:
        return None
    length, start = inner
    value = der[start : start + length]
    if len(value) != length or length == 0:
        return None
    return int.from_bytes(value, "big").bit_length()


_NIST_CURVE_NAMES = {
    "P-256": "secp256r1",
    "P-384": "secp384r1",
    "P-521": "secp521r1",
}


def curve_name(token: str) -> str | None:
    """A curve or group name as the scanner reports it: the NIST curves as their SEC names
    (`prime256v1`, `P-256` and `nistp256` are `secp256r1`), everything else as the vendored
    curve table names it. `None` for a group this table does not know (`auto`, `ffdhe2048`)."""
    token = token.strip()
    if not token or token.lower() == "auto":
        return None
    if token.lower() in ("x25519", "x448"):
        return token.upper() if token.lower() == "x448" else "X25519"
    curve = CURVES_BY_NAME.get(token)
    if curve is None:
        return None
    return _NIST_CURVE_NAMES.get(curve.name, curve.name)


# ------------------------------------------------------------------------------ building


def tls_findings(
    *,
    versions: Sequence[str],
    cipher_lists: Iterable[CipherList],
    curves: Iterable[str],
    dh_bits: Iterable[int],
    disabled: Iterable[str] = (),
) -> tuple[ProtocolConfig | SpecificAlgorithm, ...]:
    """The findings one TLS server context yields.

    One `ProtocolConfig` per enabled version (its weakness, if prohibited), one for the cipher
    configuration (suites, exclusions, weaknesses), and one `SpecificAlgorithm` per configured
    curve. The cipher configuration is separate from the versions so that a server enabling
    three versions is three protocol assets and one cipher policy, not nine."""
    out: list[ProtocolConfig | SpecificAlgorithm] = []
    for version in versions:
        weakness = protocol_weakness(version)
        out.append(
            ProtocolConfig(
                protocol_type="tls", version=version, weaknesses=(weakness,) if weakness else ()
            )
        )

    explicit: list[str] = []
    excluded: list[str] = list(disabled)
    weaknesses: list[str] = []
    for cipher_list in cipher_lists:
        explicit.extend(cipher_list.explicit)
        explicit.extend(cipher_list.unrecognized)
        excluded.extend(cipher_list.excluded)
        for keyword in cipher_list.keywords:
            flagged = keyword_weakness(keyword)
            if flagged:
                weaknesses.append(flagged)
    for name in dict.fromkeys(explicit):
        flagged = suite_weakness(name)
        if flagged:
            weaknesses.append(flagged)
    for bits in dict.fromkeys(dh_bits):
        flagged = dh_weakness(bits)
        if flagged:
            weaknesses.append(flagged)
    if explicit or excluded or weaknesses:
        out.append(
            ProtocolConfig(
                protocol_type="tls",
                cipher_suites=tuple(dict.fromkeys(explicit)),
                disabled_features=tuple(dict.fromkeys(excluded)),
                weaknesses=tuple(dict.fromkeys(weaknesses)),
            )
        )
    for token in dict.fromkeys(curves):
        resolved = curve_name(token)
        if resolved is not None:
            out.append(SpecificAlgorithm(name=resolved))
    return tuple(out)
