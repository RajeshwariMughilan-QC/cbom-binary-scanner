"""Resolve a TLS cipher-suite string into the algorithms it names.

`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` names four algorithms; reported as one
string it is not actionable. Used by M4 (config files) and M6 (live handshakes).

The decomposition is vendored (`x1/ciphersuites_generated.py`), not parsed
with a regex: names have exceptions such as `..._AES_128_CCM_8_SHA256`.

All three spellings resolve: OpenSSL `ECDHE-RSA-AES128-GCM-SHA256`, GnuTLS
`TLS_ECDHE_RSA_AES_128_GCM_SHA256`, IANA `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.x1.ciphersuites_generated import SUITES_BY_NAME
from cbom_binary_scanner._internal.x1.schema import CipherSuite

# Values that name the *absence* of an algorithm. A NULL cipher means the
# suite does not encrypt and `anon` means it does not authenticate — both are
# real and both are security-relevant, but neither is an algorithm, and
# emitting one as a component would put "NULL" in a CBOM's inventory as
# though it were a primitive somebody chose.
_NOT_AN_ALGORITHM = frozenset({"NULL", "anon"})

# TLS spells HMAC-SHA1 as plain `SHA` in a suite name (RFC 5246 §A.5:
# `TLS_RSA_WITH_AES_128_CBC_SHA` uses HMAC-SHA1). Expanded here rather than
# emitted verbatim, because a component named "SHA" is ambiguous in exactly
# the dimension a CBOM exists to pin down, and "SHA-1 is deprecated" is a
# finding a reader needs to see. The other spellings are already unambiguous.
_CANONICAL = {
    "SHA": "SHA-1",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
}


@dataclass(frozen=True)
class SuiteAlgorithm:
    """One algorithm in a suite and its role.

    The role matters: RSA for `authentication` is a signature (-> ML-DSA);
    RSA for `key_exchange` is key transport (-> ML-KEM).
    """

    role: str  # key-exchange | authentication | encryption | hash
    name: str


def _normalize(value: str) -> str:
    """Replace the upstream table's spaces with hyphens (`AES 128 GCM` -> `AES-128-GCM`)."""
    joined = "-".join(value.split())
    return _CANONICAL.get(joined, joined)


def lookup(suite_name: str) -> CipherSuite | None:
    """The suite a string names, under any of its three spellings; `None` if unknown."""
    return SUITES_BY_NAME.get(suite_name.strip())


def decompose(suite_name: str) -> tuple[SuiteAlgorithm, ...]:
    """Every algorithm a suite string names, or `()` if unknown.

    TLS 1.3 suites name only two (cipher and hash); key exchange and
    authentication are negotiated separately.
    """
    suite = lookup(suite_name)
    if suite is None:
        return ()
    fields = (
        ("key-exchange", suite.key_exchange),
        ("authentication", suite.authentication),
        ("encryption", suite.encryption),
        ("hash", suite.hash),
    )
    return tuple(
        SuiteAlgorithm(role=role, name=_normalize(value))
        for role, value in fields
        if value is not None and value not in _NOT_AN_ALGORITHM
    )
