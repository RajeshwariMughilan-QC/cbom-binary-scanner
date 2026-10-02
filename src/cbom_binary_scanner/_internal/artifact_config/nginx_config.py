"""nginx configuration parsing (M4, dossier 0009): `ssl_protocols`, `ssl_ciphers`,
`ssl_ecdh_curve`, `ssl_dhparam` and `ssl_conf_command`, with nginx's inheritance and its
`include` directive.

nginx's grammar is small and regular — a directive is a name, arguments and either `;` or a
`{ ... }` block; `#` starts a comment; arguments may be single- or double-quoted — so this is
a real tokenizer and recursive-descent parser, not a line scan. That matters for the shapes a
line scan gets wrong: a directive and its block on separate lines, several directives on one
line, a `;` inside a quoted cipher string, an `include` splicing another file's directives
into the middle of a `server` block.

**Inheritance.** `ssl_*` directives set in `http` (or `stream`) apply to every `server` that
does not set them itself; a `server` that sets one replaces it. The findings are therefore
emitted per `server` block with its *effective* settings, and identical servers collapse into
one finding group. A configuration with no `server` block at all (a `conf.d/ssl.conf` snippet
holding bare directives) is reported as the one group it is.

**What is not claimed.** An absent `ssl_protocols` produces no protocol finding: nginx's
default differs between releases, and the scanner reports what the file says.

**Hostile input.** Token count, nesting depth and include depth are bounded; an unterminated
quote or block ends the parse with whatever was read, never an exception.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from cbom_binary_scanner._internal.artifact_config.include_resolver import (
    MAX_DEPTH,
    IncludeContext,
)
from cbom_binary_scanner._internal.artifact_config.tls_policy import (
    CipherList,
    ServerConfigResult,
    normalize_tls_version,
    parse_cipher_list,
    read_dh_param_bits,
    tls_findings,
)
from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm

_MAX_TOKENS = 200_000
_MAX_BLOCK_DEPTH = 64
_MAX_GROUPS = 256

_Token = tuple[str, str]  # (kind, value): word | lbrace | rbrace | semi


def _tokenize(text: str) -> Iterator[_Token]:
    """nginx tokens. Quotes group an argument and are removed; `#` comments to end of line."""
    pos, length, emitted = 0, len(text), 0
    while pos < length and emitted < _MAX_TOKENS:
        char = text[pos]
        if char.isspace():
            pos += 1
        elif char == "#":
            newline = text.find("\n", pos)
            pos = length if newline < 0 else newline + 1
        elif char == "{":
            yield ("lbrace", "{")
            pos += 1
            emitted += 1
        elif char == "}":
            yield ("rbrace", "}")
            pos += 1
            emitted += 1
        elif char == ";":
            yield ("semi", ";")
            pos += 1
            emitted += 1
        elif char in "\"'":
            end = pos + 1
            parts: list[str] = []
            while end < length and text[end] != char:
                if text[end] == "\\" and end + 1 < length:
                    end += 1
                parts.append(text[end])
                end += 1
            yield ("word", "".join(parts))
            pos = end + 1
            emitted += 1
        else:
            end = pos
            while end < length and not text[end].isspace() and text[end] not in "{};#":
                end += 1
            yield ("word", text[pos:end])
            pos = end
            emitted += 1


@dataclass
class _Directive:
    name: str
    args: list[str]
    children: list[_Directive] | None = None


def _parse(tokens: Iterator[_Token], depth: int = 0) -> list[_Directive]:
    directives: list[_Directive] = []
    words: list[str] = []
    for kind, value in tokens:
        if kind == "word":
            words.append(value)
        elif kind == "semi":
            if words:
                directives.append(_Directive(words[0], words[1:]))
            words = []
        elif kind == "lbrace":
            children = _parse(tokens, depth + 1) if depth < _MAX_BLOCK_DEPTH else []
            if depth >= _MAX_BLOCK_DEPTH:
                _skip_block(tokens)
            if words:
                directives.append(_Directive(words[0], words[1:], children))
            words = []
        else:  # rbrace
            if words:
                directives.append(_Directive(words[0], words[1:]))
            return directives
    if words:
        directives.append(_Directive(words[0], words[1:]))
    return directives


def _skip_block(tokens: Iterator[_Token]) -> None:
    depth = 1
    for kind, _value in tokens:
        if kind == "lbrace":
            depth += 1
        elif kind == "rbrace":
            depth -= 1
            if depth == 0:
                return


@dataclass(frozen=True)
class _Ssl:
    """The effective TLS settings at one point in the configuration."""

    protocols: tuple[str, ...] | None = None
    ciphers: tuple[str, ...] = ()
    curves: tuple[str, ...] = ()
    dhparams: tuple[str, ...] = ()
    has_any: bool = False


def _apply(ssl: _Ssl, directive: _Directive) -> _Ssl:
    name, args = directive.name, directive.args
    if name == "ssl_protocols":
        versions = tuple(v for v in (normalize_tls_version(a) for a in args) if v is not None)
        return replace(ssl, protocols=versions, has_any=True)
    if name == "ssl_ciphers" and args:
        return replace(ssl, ciphers=(args[0],), has_any=True)
    if name == "ssl_ecdh_curve" and args:
        return replace(
            ssl, curves=tuple(c for c in re.split(r"[:,\s]+", args[0]) if c), has_any=True
        )
    if name == "ssl_dhparam" and args:
        return replace(ssl, dhparams=(args[0],), has_any=True)
    if name == "ssl_conf_command" and len(args) >= 2:
        option, value = args[0].lower(), args[1]
        if option in ("ciphersuites", "cipherstring"):
            return replace(ssl, ciphers=(*ssl.ciphers, value), has_any=True)
        if option in ("groups", "curves"):
            more = tuple(c for c in re.split(r"[:,\s]+", value) if c)
            return replace(ssl, curves=(*ssl.curves, *more), has_any=True)
    return ssl


@dataclass
class _Walk:
    include: IncludeContext | None
    groups: list[_Ssl] = field(default_factory=list)
    saw_server: bool = False
    limit_hit: bool = False

    def expand(self, directives: list[_Directive], depth: int) -> list[_Directive]:
        """Splice `include`d files into the list where the `include` stood."""
        out: list[_Directive] = []
        for directive in directives:
            if directive.name != "include" or not directive.args:
                out.append(directive)
                continue
            if self.include is None:
                continue
            if depth >= MAX_DEPTH:
                self.limit_hit = True
                continue
            # A relative include is relative to the main configuration's directory, as in
            # nginx, so the context is not re-based for the included file.
            for path, data in self.include.expand(directive.args[0]):
                if not self.include.enter(path):
                    continue
                try:
                    parsed = _parse(_tokenize(data.decode("utf-8", errors="replace")))
                    out.extend(self.expand(parsed, depth + 1))
                finally:
                    self.include.leave(path)
        return out

    def walk(self, directives: list[_Directive], ssl: _Ssl, depth: int) -> None:
        directives = self.expand(directives, depth)
        for directive in directives:
            ssl = _apply(ssl, directive)
        for directive in directives:
            if directive.children is None:
                continue
            if directive.name == "server":
                self.saw_server = True
                child = ssl
                for inner in self.expand(directive.children, depth):
                    child = _apply(child, inner)
                if child.has_any and len(self.groups) < _MAX_GROUPS:
                    self.groups.append(child)
                # nested blocks (`location`) cannot change TLS settings: nothing to descend into
            elif directive.name in ("http", "stream", "events", "mail"):
                self.walk(directive.children, ssl, depth)


def _dh_bits(paths: tuple[str, ...], include: IncludeContext | None) -> list[int]:
    if include is None:
        return []
    bits: list[int] = []
    for pattern in paths:
        for _path, data in include.expand(pattern, optional=True):
            found = read_dh_param_bits(data)
            if found is not None:
                bits.append(found)
    return bits


def parse_nginx_config(text: str, include: IncludeContext | None = None) -> ServerConfigResult:
    """The TLS findings of an nginx configuration, with `include`s resolved inside the scan."""
    walk = _Walk(include)
    top = _parse(_tokenize(text))
    walk.walk(top, _Ssl(), 0)
    if not walk.saw_server:
        # Bare directives (a `conf.d` snippet) or an `http` block with no server.
        effective = _Ssl()
        for directive in walk.expand(top, 0):
            effective = _apply(effective, directive)
            for inner in directive.children or []:
                if directive.name in ("http", "stream"):
                    effective = _apply(effective, inner)
        if effective.has_any:
            walk.groups.append(effective)

    findings: list[ProtocolConfig | SpecificAlgorithm] = []
    seen: set[_Ssl] = set()
    for group in walk.groups:
        if group in seen:
            continue
        seen.add(group)
        lists: list[CipherList] = [parse_cipher_list(c) for c in group.ciphers]
        findings.extend(
            tls_findings(
                versions=group.protocols or (),
                cipher_lists=lists,
                curves=group.curves,
                dh_bits=_dh_bits(group.dhparams, include),
            )
        )
    problems = tuple(include.problems) if include is not None else ()
    return ServerConfigResult(
        findings=tuple(dict.fromkeys(findings)),
        problems=problems,
        limit_hit=walk.limit_hit,
    )
