"""OpenSSH `sshd_config` / `ssh_config` (M4, dossier 0009): the algorithm lists, `Protocol`,
`Include`, and a verdict on every named algorithm.

The directives that name algorithms are `KexAlgorithms`, `Ciphers`, `MACs`,
`HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (once `PubkeyAcceptedKeyTypes`),
`HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms` and `GSSAPIKexAlgorithms`. A list may
begin with `+` (append to OpenSSH's default), `-` (remove from it) or `^` (put first), and
may contain `*` / `?` wildcards. So:

- an unprefixed list *is* the enabled set; a `+` list names algorithms that are enabled in
  addition to a default this file does not state; a `^` list is enabled too;
- a `-` list is **disabled**, recorded as such and never reported as in use;
- a wildcard is expanded against the algorithm names ssh-audit and the IANA registries know
  (`3des*` selects `3des-cbc`), and an expansion that finds nothing is kept as written.

**Verdicts are sourced.** A name is flagged when ssh-audit's database records a failure for it
that this module counts (a broken hash, cipher or too-small modulus; the subjective ones
-- "suspected back-door", "unproven" -- are not counted), when the IANA key-exchange registry
annotates it `SHOULD NOT` / `MUST NOT` (RFC 9142), or when the IANA encryption registry marks
it HISTORIC (RFC 8758). Each flag carries its source. `Protocol 1` is flagged citing the
OpenSSH 7.5 release notes, which announced removal of SSH protocol 1 support.

Every algorithm the file names anywhere is part of what it configures, but a name set inside a
`Match` or `Host` block applies only there, so each weakness it carries names that scope
(`[Match User legacy]`); `Host *` and `Match all` are global. A block runs to the next
`Match`/`Host` line or the end of its file, so one in an included file does not leak back.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.artifact_config.include_resolver import (
    MAX_DEPTH,
    IncludeContext,
)
from cbom_binary_scanner._internal.artifact_config.tls_policy import ServerConfigResult
from cbom_binary_scanner._internal.evidence import ProtocolConfig, SpecificAlgorithm
from cbom_binary_scanner._internal.x1.network_policy_generated import (
    IANA_SSH_HISTORIC,
    IANA_SSH_KEX_STATUS,
    IANA_SSH_NAMES,
    SSH_ALGORITHMS,
    SSH_FAILURE_TEXT,
)

_MAX_LINES = 50_000
_MAX_NAMES = 2048

# keyword (lower case) -> registry section
_KEYWORD_SECTION = {
    "kexalgorithms": "kex",
    "gssapikexalgorithms": "kex",
    "ciphers": "enc",
    "macs": "mac",
    "hostkeyalgorithms": "key",
    "pubkeyacceptedalgorithms": "key",
    "pubkeyacceptedkeytypes": "key",
    "hostbasedacceptedalgorithms": "key",
    "hostbasedacceptedkeytypes": "key",
    "casignaturealgorithms": "key",
}

# ssh-audit failures this module counts as a weakness: each names a broken or deprecated
# primitive or a too-small modulus. Left out as subjective or merely stylistic:
# FAIL_NSA_BACKDOORED_CURVE (a suspicion), FAIL_UNPROVEN, FAIL_UNTRUSTED, FAIL_UNKNOWN,
# FAIL_RIJNDAEL, FAIL_RIPEMD, FAIL_SEED, FAIL_SERPENT.
_COUNTED_FAILURES = frozenset(
    {
        "FAIL_1024BIT_MODULUS",
        "FAIL_3DES",
        "FAIL_BLOWFISH",
        "FAIL_CAST",
        "FAIL_DES",
        "FAIL_IDEA",
        "FAIL_LOGJAM_ATTACK",
        "FAIL_MD5",
        "FAIL_PLAINTEXT",
        "FAIL_RC4",
        "FAIL_SHA1",
        "FAIL_SMALL_ECC_MODULUS",
    }
)

_NIST_CURVES = {
    "nistp256": "secp256r1",
    "nistp384": "secp384r1",
    "nistp521": "secp521r1",
}  # RFC 5656
_HASH = {
    "sha1": "SHA-1",
    "sha2-256": "SHA-256",
    "sha256": "SHA-256",
    "sha2-384": "SHA-384",
    "sha384": "SHA-384",
    "sha2-512": "SHA-512",
    "sha512": "SHA-512",
    "md5": "MD5",
}


def _known_names(section: str) -> set[str]:
    return set(SSH_ALGORITHMS.get(section, {})) | set(IANA_SSH_NAMES.get(section, frozenset()))


def _expand(pattern: str, section: str) -> list[str]:
    """A name, or a wildcard expanded against the names the vendored sources know."""
    if not any(c in pattern for c in "*?["):
        return [pattern]
    matches = sorted(n for n in _known_names(section) if fnmatch.fnmatchcase(n, pattern))
    return matches or [pattern]


def weaknesses_of(section: str, name: str) -> list[str]:
    """Every sourced reason `name` is flagged, as `ssh-<section>:<name> (reason [source])`."""
    reasons: list[str] = []
    for failure in SSH_ALGORITHMS.get(section, {}).get(name, ()):
        if failure in _COUNTED_FAILURES:
            reasons.append(f"{SSH_FAILURE_TEXT[failure]} [ssh-audit {failure}]")
    if section == "kex":
        status = IANA_SSH_KEX_STATUS.get(name)
        if status in ("SHOULD NOT", "MUST NOT"):
            reasons.append(f"IANA SSH key-exchange registry: {status} (RFC 9142)")
    if name in IANA_SSH_HISTORIC.get(section, frozenset()):
        reasons.append("IANA SSH registry marks it HISTORIC")
    return [f"ssh-{section}:{name} ({'; '.join(reasons)})"] if reasons else []


# --------------------------------------------------------------- algorithm names -> algorithms


def algorithms_of(section: str, name: str) -> tuple[str, ...]:
    """The algorithms a registered SSH name denotes, by the naming rules of RFC 4253, 4344,
    5656, 8332, 8731 and OpenSSH's PROTOCOL file. A name matching no rule yields nothing: the
    scanner reports no algorithm it cannot derive from the name."""
    base = re.sub(r"-cert-v01@openssh\.com$", "", name)
    base = re.sub(r"^sk-", "", base)
    base = re.sub(r"@openssh\.com$", "", base)
    out: list[str] = []
    if section == "enc":
        found = re.fullmatch(r"aes(128|192|256)-(ctr|cbc|gcm)", base)
        if found:
            out.append(f"AES-{found.group(1)}-{found.group(2).upper()}")
        elif base == "chacha20-poly1305":
            out.append("ChaCha20-Poly1305")
        elif base == "3des-cbc":
            out.append("3DES-EDE-CBC")
        elif base.startswith("arcfour"):
            out.append("RC4")
        elif base == "blowfish-cbc":
            out.append("Blowfish")
        elif base == "cast128-cbc":
            out.append("CAST5")
        elif base == "des-cbc":
            out.append("DES")
    elif section == "mac":
        found = re.fullmatch(r"hmac-(md5|sha1|sha2-256|sha2-512)(?:-etm)?(?:-96)?", base)
        if found:
            out.append("HMAC-" + _HASH[found.group(1)])
        else:
            umac = re.fullmatch(r"umac-(64|128)(?:-etm)?", base)
            if umac:
                out.append(f"UMAC-{umac.group(1)}")
    elif section == "kex":
        out.extend(_kex_algorithms(base))
    elif section == "key":
        if base in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
            out.append("RSA")
            out.append("SHA-1" if base == "ssh-rsa" else _HASH[base.removeprefix("rsa-")])
        elif base == "ssh-ed25519":
            out.append("Ed25519")
        elif base == "ssh-ed448":
            out.append("Ed448")
        elif base == "ssh-dss":
            out.append("DSA")
        else:
            found = re.fullmatch(r"ecdsa-sha2-(nistp(?:256|384|521))", base)
            if found:
                out += ["ECDSA", _NIST_CURVES[found.group(1)]]
    return tuple(dict.fromkeys(out))


def _kex_algorithms(base: str) -> list[str]:
    out: list[str] = []
    hash_part = ""
    stem = re.sub(r"@libssh\.org$", "", base)
    if "-" in stem:
        stem, _, tail = stem.rpartition("-")
        hash_part = _HASH.get(tail, "")
        if not hash_part and tail in ("sha2",):
            hash_part = ""
    mlkem = re.match(r"mlkem(\d+)", stem)
    if mlkem:
        out.append(f"ML-KEM-{mlkem.group(1)}")
        stem = stem[mlkem.end() :]
    if stem == "curve25519" or stem.endswith("x25519"):
        out.append("X25519")
    elif stem == "curve448":
        out.append("X448")
    elif stem.startswith("diffie-hellman"):
        out.append("DH")
    else:
        found = re.fullmatch(r"ecdh-sha2-(nistp(?:256|384|521))", base)
        if found:
            out += ["ECDH", _NIST_CURVES[found.group(1)]]
            hash_part = ""
        elif stem.endswith(tuple(_NIST_CURVES)):
            out.append("ECDH")
            out.append(_NIST_CURVES[stem[stem.rindex("nistp") :]])
    if hash_part and out:
        out.append(hash_part)
    return out


# --------------------------------------------------------------------------------- parsing


@dataclass
class _Lists:
    enabled: dict[str, list[str]] = field(default_factory=dict)  # section -> names
    disabled: dict[str, list[str]] = field(default_factory=dict)
    protocol_one: list[str] = field(default_factory=list)  # scopes Protocol 1 was set in
    scopes: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    total: int = 0

    def add(self, section: str, names: list[str], *, disabled: bool, scope: str = "") -> None:
        bucket = (self.disabled if disabled else self.enabled).setdefault(section, [])
        for name in names:
            if not disabled:
                seen = self.scopes.setdefault((section, name), [])
                if scope not in seen:
                    seen.append(scope)
            if name not in bucket and self.total < _MAX_NAMES:
                bucket.append(name)
                self.total += 1


def _split_line(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    match = re.match(r"^(\S+?)(?:\s*=\s*|\s+)(.*)$", stripped)
    if match is None:
        return None
    value = match.group(2).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return match.group(1).lower(), value


def _scope_of(keyword: str, value: str) -> str:
    """The block a `Match`/`Host` line opens; "" for one that applies everywhere."""
    words = value.split()
    if keyword == "host" and words == ["*"]:
        return ""
    if keyword == "match" and [w.lower() for w in words] == ["all"]:
        return ""
    return f"{'Match' if keyword == 'match' else 'Host'} {' '.join(words)}"


def _scoped(text: str, scopes: list[str]) -> list[str]:
    """`text` once per scope it was set in, each non-global one named."""
    return [text if not scope else f"{text} [{scope}]" for scope in scopes or [""]]


def _read(
    text: str, lists: _Lists, include: IncludeContext | None, depth: int, scope: str = ""
) -> bool:
    limit_hit = False
    for count, line in enumerate(text.splitlines()):
        if count >= _MAX_LINES:
            break
        parsed = _split_line(line)
        if parsed is None:
            continue
        keyword, value = parsed
        if keyword == "include" and include is not None:
            if depth >= MAX_DEPTH:
                limit_hit = True
                continue
            for pattern in value.split():
                for path, data in include.expand(pattern):
                    if not include.enter(path):
                        continue
                    try:
                        limit_hit |= _read(
                            data.decode("utf-8", errors="replace"),
                            lists,
                            include,
                            depth + 1,
                            scope,
                        )
                    finally:
                        include.leave(path)
        elif keyword in ("match", "host"):
            scope = _scope_of(keyword, value)
        elif keyword == "protocol":
            if "1" in re.split(r"[,\s]+", value) and scope not in lists.protocol_one:
                lists.protocol_one.append(scope)
        elif keyword in _KEYWORD_SECTION:
            section = _KEYWORD_SECTION[keyword]
            prefix = value[:1] if value[:1] in "+-^" else ""
            names: list[str] = []
            for item in value[len(prefix) :].split(","):
                item = item.strip()
                if item:
                    names.extend(_expand(item, section))
            lists.add(section, names, disabled=prefix == "-", scope=scope)
    return limit_hit


def parse_ssh_config(text: str, include: IncludeContext | None = None) -> ServerConfigResult:
    """The SSH algorithm findings of an `sshd_config` or `ssh_config`."""
    lists = _Lists()
    limit_hit = _read(text, lists, include, 0)

    enabled: list[str] = []
    weak: list[str] = []
    algorithms: list[str] = []
    for section in ("kex", "key", "enc", "mac"):
        for name in lists.enabled.get(section, []):
            enabled.append(name)
            for weakness in weaknesses_of(section, name):
                weak.extend(_scoped(weakness, lists.scopes.get((section, name), [])))
            algorithms.extend(algorithms_of(section, name))
    disabled = [
        n for section in ("kex", "key", "enc", "mac") for n in lists.disabled.get(section, [])
    ]
    if lists.protocol_one:
        weak.extend(
            _scoped(
                "ssh-protocol:1 (OpenSSH 7.5 release notes: support for the SSH v.1 protocol "
                "is being removed)",
                lists.protocol_one,
            )
        )

    findings: list[ProtocolConfig | SpecificAlgorithm] = []
    if enabled or disabled or weak:
        findings.append(
            ProtocolConfig(
                protocol_type="ssh",
                cipher_suites=tuple(dict.fromkeys(enabled)),
                disabled_features=tuple(dict.fromkeys(disabled)),
                weaknesses=tuple(dict.fromkeys(weak)),
            )
        )
    findings.extend(SpecificAlgorithm(name=a) for a in dict.fromkeys(algorithms))
    return ServerConfigResult(
        findings=tuple(findings),
        problems=tuple(include.problems) if include is not None else (),
        limit_hit=limit_hit,
    )
