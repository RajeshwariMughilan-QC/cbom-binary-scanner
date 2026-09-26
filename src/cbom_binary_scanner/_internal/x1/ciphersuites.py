"""Resolving a recovered TLS cipher-suite string into the algorithms it names.

A cipher suite is a *compound* identity: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
names four algorithms, and reporting it as one opaque component tells a CBOM
reader nothing they can act on. Until this module, every place a suite was
recovered — M4 reading `ciphers` out of an `openssl.cnf`, a `java.security`
entry or a Spring config, M6 reading `SSL_CIPHER_get_name` off a live
handshake — stopped at the string.

The decomposition is vendored, not inferred: parsing a suite name with a
regex would be guessing at a naming convention that has exceptions
(`TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256` has a two-token cipher mode and an
8-bit tag length in the middle of the name), and the authoritative answer is
published. See `x1/ciphersuites_generated.py`.

**Three names per suite, and that is the point.** An `openssl.cnf` says
`ECDHE-RSA-AES128-GCM-SHA256`; GnuTLS says
`TLS_ECDHE_RSA_AES_128_GCM_SHA256`; IANA says
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. All three resolve here, because the
scanner reads whichever one the artifact happens to contain.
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
    """One algorithm a suite names, and the role it plays in it.

    `role` is carried because the same algorithm means different things in
    different positions: RSA as `authentication` is a signature, RSA as
    `key_exchange` is key transport, and a migration plan treats them
    differently (the first wants ML-DSA, the second ML-KEM).
    """

    role: str  # key-exchange | authentication | encryption | hash
    name: str


def _normalize(value: str) -> str:
    """The upstream table separates tokens with spaces (`AES 128 GCM`);
    hyphens are the conventional spelling everywhere else in this project."""
    joined = "-".join(value.split())
    return _CANONICAL.get(joined, joined)


def lookup(suite_name: str) -> CipherSuite | None:
    """The suite a recovered string names, under any of its three spellings.

    Returns `None` for an unknown string rather than attempting to parse it:
    an unrecognised suite is a coverage fact, and a guessed decomposition
    would be indistinguishable from a real one downstream.
    """
    return SUITES_BY_NAME.get(suite_name.strip())


def decompose(suite_name: str) -> tuple[SuiteAlgorithm, ...]:
    """Every algorithm a recovered suite string names, or `()` if unknown.

    A TLS 1.3 suite yields two algorithms, not four: its key exchange and
    authentication are negotiated separately from the suite and genuinely are
    not named by it. Reporting them as unknown would be wrong in the other
    direction — the suite does not fail to say, it has nothing to say.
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
