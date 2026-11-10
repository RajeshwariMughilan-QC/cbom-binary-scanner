"""Python decision points with no parameter a rule can read, and why (dossier 0024).

The API coverage measurement (`scripts/param_api_coverage.py --library python:<lib>`) counts a
KB decision point as covered when a rule reads one of its arguments, explained when the call
itself names the algorithm (its rule states it) or when it is listed here with the reason no
argument is readable. Anything else is missing.
"""

from __future__ import annotations

NO_PARAMETER: dict[str, str] = {
    "authlib.jose.jwt.encode": "the algorithm is the `alg` member of the header dict argument",
    "authlib.jose.JsonWebSignature.serialize_compact": (
        "the algorithm is the `alg` member of the protected-header dict"
    ),
    "authlib.jose.JsonWebEncryption.serialize_compact": (
        "the algorithms are the `alg` / `enc` members of the protected-header dict"
    ),
    "josepy.JWK.load": "the key type is read from the PEM / DER data at run time",
    "OpenSSL.SSL.Connection": "the protocol settings are the Context's, read at its own calls",
    "gnupg.GPG": "a handle on the gpg binary; algorithms are chosen at gen_key_input / encrypt",
    "tink.KeysetHandle.primitive": (
        "the primitive class names an interface; the algorithm is the keyset's template, read "
        "at new_keyset_handle"
    ),
}
