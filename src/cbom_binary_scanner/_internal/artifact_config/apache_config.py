"""Apache httpd `mod_ssl` configuration (M4, dossier 0009): `SSLProtocol`, `SSLCipherSuite`,
`SSLOpenSSLConfCmd` (curves, groups, DH parameters), `Include` / `IncludeOptional`.

Apache's file is line oriented, with `\\` continuing a line, directive names that are
case-insensitive, and `<Section args> ... </Section>` containers. Settings made at the global
level apply to every `<VirtualHost>` that does not make them itself, so findings are emitted
per virtual host with its effective settings (and as one group when there is no virtual host).
`<IfModule>`, `<IfDefine>`, `<Directory>` and the like are descended into: a `mod_ssl` setting
in an `<IfModule mod_ssl.c>` is the common case, and which condition holds at run time is not
known from the file, so the setting is reported.

**`SSLProtocol` semantics** are those of mod_ssl's own parser, confirmed against the httpd 2.4
manual: `all` is `+SSLv3 +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3`, `+x` adds, `-x` removes, and a
bare `x` (no sign) states the set exactly. So `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1` is
TLS 1.2 and 1.3, and a bare `SSLProtocol TLSv1` is TLS 1.0 alone. An absent directive says
nothing: httpd's default has changed between releases.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from cbom_binary_scanner._internal.artifact_config.include_resolver import (
    MAX_DEPTH,
    IncludeContext,
)
from cbom_binary_scanner._internal.artifact_config.tls_policy import (
    ALL_TLS_VERSIONS,
    CipherList,
    ServerConfigResult,
    normalize_tls_version,
    parse_cipher_list,
    read_dh_param_bits,
    tls_findings,
)
from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm

_MAX_LINES = 100_000
_MAX_GROUPS = 256
# What `all` expands to (httpd 2.4 manual, SSLProtocol).
_ALL = frozenset({"SSLv3", "1.0", "1.1", "1.2", "1.3"})


@dataclass
class _Line:
    name: str  # lower-cased directive or `<section`
    args: list[str]
    children: list[_Line] | None = None
    closing: bool = False


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    for match in re.finditer(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|(\S+)', text):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        args.append(value if value is not None else match.group(3))
    return args


def _logical_lines(text: str) -> list[str]:
    lines: list[str] = []
    pending = ""
    for count, raw in enumerate(text.splitlines()):
        if count >= _MAX_LINES:
            break
        line = raw.rstrip()
        if pending:
            line = line.lstrip()  # the continuation's indentation is not part of the value
        if line.endswith("\\"):
            pending += line[:-1]
            continue
        lines.append(pending + line)
        pending = ""
    if pending:
        lines.append(pending)
    return lines


def _parse(lines: list[str]) -> list[_Line]:
    root: list[_Line] = []
    stack: list[list[_Line]] = [root]
    names: list[str] = []
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("</"):
            closing = stripped[2:].rstrip(">").strip().lower()
            if closing in names:
                while names and names[-1] != closing:
                    names.pop()
                    stack.pop()
                if names:
                    names.pop()
                    stack.pop()
            continue
        if stripped.startswith("<"):
            body = stripped[1:].rstrip(">").strip()
            parts = _split_args(body)
            if not parts:
                continue
            section = _Line("<" + parts[0].lower(), parts[1:], [])
            stack[-1].append(section)
            if len(stack) < 64:
                assert section.children is not None
                stack.append(section.children)
                names.append(parts[0].lower())
            continue
        parts = _split_args(stripped)
        if parts:
            stack[-1].append(_Line(parts[0].lower(), parts[1:]))
    return root


@dataclass(frozen=True)
class _Ssl:
    protocols: frozenset[str] | None = None
    suite: str | None = None  # SSLCipherSuite: a virtual host's replaces the global one
    conf_ciphers: tuple[str, ...] = ()  # SSLOpenSSLConfCmd CipherString / Ciphersuites
    curves: tuple[str, ...] = ()
    dhparams: tuple[str, ...] = ()
    has_any: bool = False


def _protocols(args: list[str]) -> frozenset[str]:
    """mod_ssl's SSLProtocol: `all`, `+x`, `-x`, and bare `x` (an exact set)."""
    chosen: set[str] = set()
    reset_done = False
    for arg in args:
        token = arg.strip()
        if token.lower() == "all":
            chosen |= _ALL
            continue
        sign = token[0] if token[:1] in "+-" else ""
        if token[len(sign) :].lower() == "all":  # `+all` / `-all`
            if sign == "-":
                chosen.clear()
            else:
                chosen |= _ALL
            continue
        version = normalize_tls_version(token[len(sign) :])
        if version is None:
            continue
        if sign == "+":
            chosen.add(version)
        elif sign == "-":
            chosen.discard(version)
        else:
            if not reset_done:
                chosen.clear()
                reset_done = True
            chosen.add(version)
    return frozenset(chosen)


def _apply(ssl: _Ssl, line: _Line) -> _Ssl:
    name, args = line.name, line.args
    if name == "sslprotocol":
        return replace(ssl, protocols=_protocols(args), has_any=True)
    if name == "sslciphersuite" and args:
        # `SSLCipherSuite TLSv1.3 <suites>` qualifies the list by protocol.
        value = args[-1] if len(args) > 1 and normalize_tls_version(args[0]) else args[0]
        return replace(ssl, suite=value, has_any=True)
    if name == "sslopensslconfcmd" and len(args) >= 2:
        option, value = args[0].lower(), args[1]
        if option in ("curves", "groups"):
            more = tuple(c for c in re.split(r"[:,\s]+", value) if c)
            return replace(ssl, curves=(*ssl.curves, *more), has_any=True)
        if option == "dhparameters":
            return replace(ssl, dhparams=(value,), has_any=True)
        if option in ("ciphersuites", "cipherstring"):
            return replace(ssl, conf_ciphers=(*ssl.conf_ciphers, value), has_any=True)
    return ssl


@dataclass
class _Walk:
    include: IncludeContext | None
    groups: list[_Ssl] = field(default_factory=list)
    saw_vhost: bool = False
    limit_hit: bool = False

    def expand(self, lines: list[_Line], depth: int) -> list[_Line]:
        out: list[_Line] = []
        for line in lines:
            if line.name in ("include", "includeoptional") and line.args:
                if self.include is None:
                    continue
                if depth >= MAX_DEPTH:
                    self.limit_hit = True
                    continue
                for path, data in self.include.expand(line.args[0]):
                    if not self.include.enter(path):
                        continue
                    try:
                        parsed = _parse(_logical_lines(data.decode("utf-8", errors="replace")))
                        out.extend(self.expand(parsed, depth + 1))
                    finally:
                        self.include.leave(path)
                continue
            if line.children is not None:
                line = _Line(line.name, line.args, self.expand(line.children, depth))
            out.append(line)
        return out

    def settings(self, lines: list[_Line], ssl: _Ssl) -> _Ssl:
        """Apply the directives in `lines`, descending into non-vhost sections."""
        for line in lines:
            if line.children is not None:
                if line.name != "<virtualhost":
                    ssl = self.settings(line.children, ssl)
            else:
                ssl = _apply(ssl, line)
        return ssl

    def vhosts(self, lines: list[_Line], ssl: _Ssl) -> None:
        for line in lines:
            if line.children is None:
                continue
            if line.name == "<virtualhost":
                self.saw_vhost = True
                effective = self.settings(line.children, ssl)
                if effective.has_any and len(self.groups) < _MAX_GROUPS:
                    self.groups.append(effective)
            else:
                self.vhosts(line.children, ssl)


def parse_apache_config(text: str, include: IncludeContext | None = None) -> ServerConfigResult:
    """The TLS findings of an Apache httpd configuration (`httpd.conf`, `ssl.conf`, a vhost)."""
    walk = _Walk(include)
    lines = walk.expand(_parse(_logical_lines(text)), 0)
    base = walk.settings(lines, _Ssl())
    walk.vhosts(lines, base)
    if not walk.saw_vhost and base.has_any:
        walk.groups.append(base)

    findings: list[ProtocolConfig | SpecificAlgorithm] = []
    seen: set[_Ssl] = set()
    for group in walk.groups:
        if group in seen:
            continue
        seen.add(group)
        versions = tuple(v for v in ALL_TLS_VERSIONS if v in (group.protocols or ()))
        ciphers = [c for c in (group.suite, *group.conf_ciphers) if c]
        lists: list[CipherList] = [parse_cipher_list(c) for c in ciphers]
        bits: list[int] = []
        if include is not None:
            for pattern in group.dhparams:
                for _path, data in include.expand(pattern, optional=True):
                    found = read_dh_param_bits(data)
                    if found is not None:
                        bits.append(found)
        findings.extend(
            tls_findings(versions=versions, cipher_lists=lists, curves=group.curves, dh_bits=bits)
        )
    return ServerConfigResult(
        findings=tuple(dict.fromkeys(findings)),
        problems=tuple(include.problems) if include is not None else (),
        limit_hit=walk.limit_hit,
    )
