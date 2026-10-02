"""HAProxy configuration (M4, dossier 0009): the `ssl-default-bind-*` family in `global` and
`defaults`, per-`bind` overrides (`ciphers`, `ciphersuites`, `curves`, `ssl-min-ver`,
`ssl-max-ver`, `no-sslv3` ... `force-tlsv12`), `ssl-dh-param-file` and
`tune.ssl.default-dh-param`.

HAProxy has no `include`; its sections are introduced by a keyword at the start of a line
(`global`, `defaults`, `frontend`, `backend`, `listen`) and its directives are indented
lines. Only a `bind` carrying the `ssl` keyword terminates TLS, so only those produce
findings, each with the defaults it inherits and the options it overrides.

**Diffie-Hellman size.** `tune.ssl.default-dh-param` is a *maximum* (the HAProxy manual:
the final size "will not exceed this maximum value"), so a value below the 2048-bit
minimum proves the parameters are weak and a larger one proves nothing; only the first
is reported.

**What is claimed about protocols.** `ssl-min-ver`/`ssl-max-ver` and `force-*` state a
range, so the versions inside the range (less any `no-*`) are reported as enabled. A bare
`no-sslv3` or `no-tlsv10` states only what is *off*; it is recorded as a disabled feature and
does not make every other version "enabled", because HAProxy's own default minimum depends on
the release and the TLS library.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from cbom_binary_scanner._internal.artifact_config.include_resolver import IncludeContext
from cbom_binary_scanner._internal.artifact_config.tls_policy import (
    ServerConfigResult,
    normalize_tls_version,
    parse_cipher_list,
    read_dh_param_bits,
    tls_findings,
    version_label,
)
from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm

_MAX_LINES = 100_000
_MAX_BINDS = 256
_SECTIONS = frozenset(
    {"global", "defaults", "frontend", "backend", "listen", "userlist", "peers", "resolvers"}
)
# HAProxy's version order, oldest first (SSLv2 is not selectable).
_ORDER = ("SSLv3", "1.0", "1.1", "1.2", "1.3")
_NO_FLAG = {
    "no-sslv3": "SSLv3",
    "no-tlsv10": "1.0",
    "no-tlsv11": "1.1",
    "no-tlsv12": "1.2",
    "no-tlsv13": "1.3",
}
_FORCE_FLAG = {
    "force-sslv3": "SSLv3",
    "force-tlsv10": "1.0",
    "force-tlsv11": "1.1",
    "force-tlsv12": "1.2",
    "force-tlsv13": "1.3",
}


@dataclass(frozen=True)
class _Bind:
    ciphers: str | None = None  # `ciphers`: TLS <= 1.2 list, replaces the default
    ciphersuites: str | None = None  # `ciphersuites`: TLS 1.3 list, replaces the default
    curves: tuple[str, ...] = ()
    min_ver: str | None = None
    max_ver: str | None = None
    off: tuple[str, ...] = ()  # versions switched off by no-*
    forced: str | None = None


def _strip_comment(raw: str) -> str:
    """Drop a trailing `# comment`, leaving a `#` inside quotes alone."""
    quote = ""
    for index, char in enumerate(raw):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#":
            return raw[:index]
    return raw


def _tokens(line: str) -> list[str]:
    return [
        m.group(1)
        if m.group(1) is not None
        else m.group(2)
        if m.group(2) is not None
        else m.group(3)
        for m in re.finditer(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|(\S+)', line)
    ]


def _options(tokens: list[str], base: _Bind) -> _Bind:
    """Fold bind-style options (`ciphers X`, `ssl-min-ver V`, `no-tlsv10`) over `base`."""
    ciphers, ciphersuites, curves = base.ciphers, base.ciphersuites, base.curves
    min_ver, max_ver, off, forced = base.min_ver, base.max_ver, list(base.off), base.forced
    index = 0
    while index < len(tokens):
        word = tokens[index].lower()
        value = tokens[index + 1] if index + 1 < len(tokens) else ""
        if word == "ciphers" and value:
            ciphers = value
            index += 2
        elif word == "ciphersuites" and value:
            ciphersuites = value
            index += 2
        elif word == "curves" and value:
            curves = tuple(c for c in re.split(r"[:,\s]+", value) if c)
            index += 2
        elif word == "ssl-min-ver" and value:
            min_ver = normalize_tls_version(value) or min_ver
            index += 2
        elif word == "ssl-max-ver" and value:
            max_ver = normalize_tls_version(value) or max_ver
            index += 2
        elif word in _NO_FLAG:
            off.append(_NO_FLAG[word])
            index += 1
        elif word in _FORCE_FLAG:
            forced = _FORCE_FLAG[word]
            index += 1
        else:
            index += 1
    return _Bind(ciphers, ciphersuites, curves, min_ver, max_ver, tuple(dict.fromkeys(off)), forced)


def _enabled(bind: _Bind) -> tuple[str, ...]:
    if bind.forced is not None:
        return (bind.forced,)
    if bind.min_ver is None:
        return ()
    low = _ORDER.index(bind.min_ver) if bind.min_ver in _ORDER else 0
    high = _ORDER.index(bind.max_ver) if bind.max_ver in _ORDER else len(_ORDER) - 1
    return tuple(v for v in _ORDER[low : high + 1] if v not in bind.off)


@dataclass
class _State:
    defaults: _Bind = field(default_factory=_Bind)
    dh_files: list[str] = field(default_factory=list)
    dh_bits: list[int] = field(default_factory=list)
    binds: list[_Bind] = field(default_factory=list)


def parse_haproxy_config(text: str, include: IncludeContext | None = None) -> ServerConfigResult:
    """The TLS findings of a `haproxy.cfg`."""
    state = _State()
    section = ""
    for count, raw in enumerate(text.splitlines()):
        if count >= _MAX_LINES:
            break
        line = _strip_comment(raw).strip()
        if not line:
            continue
        tokens = _tokens(line)
        if not tokens:
            continue
        keyword = tokens[0].lower()
        if not raw[:1].isspace() and keyword in _SECTIONS:
            section = keyword
            continue
        rest = tokens[1:]
        if keyword == "ssl-default-bind-ciphers" and rest:
            state.defaults = replace(state.defaults, ciphers=rest[0])
        elif keyword == "ssl-default-bind-ciphersuites" and rest:
            state.defaults = replace(state.defaults, ciphersuites=rest[0])
        elif keyword == "ssl-default-bind-curves" and rest:
            state.defaults = replace(
                state.defaults, curves=tuple(c for c in re.split(r"[:,\s]+", rest[0]) if c)
            )
        elif keyword == "ssl-default-bind-options":
            state.defaults = _options(rest, state.defaults)
        elif keyword == "ssl-dh-param-file" and rest:
            state.dh_files.append(rest[0])
        elif keyword == "tune.ssl.default-dh-param" and rest and rest[0].isdigit():
            state.dh_bits.append(int(rest[0]))
        elif (
            keyword == "bind"
            and section in ("frontend", "listen", "defaults")
            and len(state.binds) < _MAX_BINDS
        ):
            options = [t.lower() for t in rest]
            if "ssl" in options:
                state.binds.append(_options(rest, state.defaults))

    dh_bits = list(state.dh_bits)
    if include is not None:
        for pattern in state.dh_files:
            for _path, data in include.expand(pattern, optional=True):
                found = read_dh_param_bits(data)
                if found is not None:
                    dh_bits.append(found)

    findings: list[ProtocolConfig | SpecificAlgorithm] = []
    seen: set[_Bind] = set()
    for bind in state.binds:
        if bind in seen:
            continue
        seen.add(bind)
        findings.extend(
            tls_findings(
                versions=_enabled(bind),
                cipher_lists=[parse_cipher_list(c) for c in (bind.ciphers, bind.ciphersuites) if c],
                curves=bind.curves,
                dh_bits=dh_bits,
                disabled=[version_label(v) for v in bind.off],
            )
        )
    if not state.binds and (
        state.defaults.ciphers
        or state.defaults.ciphersuites
        or state.defaults.min_ver
        or state.dh_bits
    ):
        # `ssl-default-bind-*` with no TLS bind in this file (the binds live in another file).
        bind = state.defaults
        findings.extend(
            tls_findings(
                versions=_enabled(bind),
                cipher_lists=[parse_cipher_list(c) for c in (bind.ciphers, bind.ciphersuites) if c],
                curves=bind.curves,
                dh_bits=dh_bits,
                disabled=[version_label(v) for v in bind.off],
            )
        )
    return ServerConfigResult(
        findings=tuple(dict.fromkeys(findings)),
        problems=tuple(include.problems) if include is not None else (),
    )
