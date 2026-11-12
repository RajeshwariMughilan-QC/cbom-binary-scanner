"""Which native binaries the C parameter rules apply to, and the API they watch (dossier 0020).

The `--ghidra` pass reads a C binary's crypto calls when the binary *imports* the crypto API:
calls through the PLT / import table keep their names even stripped. A binary that only
*defines* the API -- the library itself, or a static link of it -- holds the library's own calls
too, with no names separating the application's; that case is workstream W7 (research), and it
is reported as not analysed rather than half-analysed.

    imports = c_crypto_imports(data)
    if imports and imports.imported: ...   # run Ghidra with api_names()
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

from cbom_binary_scanner._internal.native.binary_image import ImageFormat, read_image
from cbom_binary_scanner._internal.native.symbol_table import symbol_table
from cbom_binary_scanner._internal.params import (
    liboqs_tables,
    mbedtls_tables,
    nss_decode,
    qt_decode,
    s2n_decode,
    sodium_tables,
)
from cbom_binary_scanner._internal.params.c_constants_generated import (
    OPENSSL_API,
    OPENSSL_DECISIONS,
)
from cbom_binary_scanner._internal.params.cpp_abi import itanium_qualified
from cbom_binary_scanner._internal.params.rules import load_rules
from cbom_binary_scanner._internal.params.win_constants_generated import (
    WINDOWS_API,
    WINDOWS_DECISIONS,
)


@cache
def _mbedtls(kind: str) -> frozenset[str]:
    """The knowledge base's mbedTLS and PSA lists (`api` or `decisions`, dossier 0022)."""
    return mbedtls_tables.api(f"mbedtls_{kind}") | mbedtls_tables.api(f"mbedtls_psa_{kind}")


@cache
def _liboqs(kind: str) -> frozenset[str]:
    """The knowledge base's liboqs lists (`api` or `decisions`, dossier 0025)."""
    return liboqs_tables.api(f"liboqs_{kind}")


@cache
def _sodium(kind: str) -> frozenset[str]:
    """The knowledge base's libsodium and libargon2 lists (dossier 0026)."""
    return sodium_tables.api(f"libsodium_{kind}") | sodium_tables.api(f"libargon2_{kind}")


@cache
def _s2n(kind: str) -> frozenset[str]:
    """The knowledge base's s2n-tls lists (dossier 0029)."""
    return frozenset(s2n_decode.document()[f"s2n_{kind}"])


@cache
def _botan(kind: str) -> frozenset[str]:
    """The knowledge base's Botan lists, as qualified C++ names (dossier 0031)."""
    return frozenset(_botan_tables()[f"botan_{kind}"])


@cache
def _botan_tables() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    loaded: dict[str, Any] = json.loads(
        package.joinpath("botan_tables_generated.json").read_text(encoding="utf-8")
    )
    return loaded


@cache
def _qt(kind: str) -> frozenset[str]:
    """The knowledge base's Qt lists, as qualified C++ names (dossier 0031)."""
    return frozenset(qt_decode.document()[f"qt_{kind}"])


@cache
def _nss(kind: str) -> frozenset[str]:
    """The knowledge base's NSS lists (dossier 0030)."""
    return frozenset(nss_decode.document()[f"nss_{kind}"])


@cache
def api_names() -> frozenset[str]:
    """Every C crypto API name: the knowledge base's OpenSSL, Windows and mbedTLS lists and
    every rule's function."""
    rules = load_rules("c")
    named = frozenset(s for r in rules.rules for s in r.symbols)
    return (
        OPENSSL_API
        | WINDOWS_API
        | _mbedtls("api")
        | _liboqs("api")
        | _sodium("api")
        | _s2n("api")
        | _nss("api")
        | _botan("api")
        | _qt("api")
        | named
    )


def normalise(name: str) -> str:
    """A symbol as a binary spells it -> the C name: `EVP_sha256@OPENSSL_3.0.0`, Mach-O's
    `_EVP_sha256` and PE's `__imp_EVP_sha256` are all `EVP_sha256`; a mangled C++ name its
    qualified name (`_ZN5Botan11Cipher_Mode6createE...` -> `Botan::Cipher_Mode::create`)."""
    if name.startswith(("_Z", "__Z")):
        return itanium_qualified(name) or name
    name = name.split("@", 1)[0] or name
    for prefix in ("__imp_", "_"):
        if name.startswith(prefix) and name[len(prefix) :] in api_names():
            return name[len(prefix) :]
    return name


# Decision points (the knowledge base's role) that carry no parameter the schema records, each
# with why. Not gaps: scripts/param_api_coverage.py lists them as explained, and a call to one is
# not reported as unclassified.
NO_PARAMETER: dict[str, str] = {
    "SSL_new": "takes an SSL_CTX: its settings are read where the context is configured",
    "EVP_MAC_CTX_new": "takes an EVP_MAC object; the algorithm is read at EVP_MAC_fetch",
    "EVP_KDF_CTX_new": "takes an EVP_KDF object; the algorithm is read at EVP_KDF_fetch",
    "HMAC_CTX_new": "no arguments; the hash is read at HMAC_Init_ex",
    "SSL_CTX_set_verify": "peer-verification mode: not a cryptographic parameter",
    "SSL_set_verify": "peer-verification mode: not a cryptographic parameter",
    "CryptImportKey": "the key's ALG_ID is inside the imported blob's bytes, not an argument",
    "AcquireCredentialsHandle": "the A/W macro: a binary calls AcquireCredentialsHandleA or W",
    "InitializeSecurityContext": "the A/W macro: a binary calls the A or W function",
    "InitializeSecurityContextA": "context-request flags: the protocols come from the credential",
    "InitializeSecurityContextW": "context-request flags: the protocols come from the credential",
    "AcceptSecurityContext": "context-request flags: the protocols come from the credential",
    "mbedtls_cipher_setup": "takes a cipher info; read at mbedtls_cipher_info_from_*",
    "mbedtls_md_init_ctx": "takes a digest info; read at mbedtls_md_info_from_*",
    "mbedtls_pk_setup": "takes a pk info; the algorithm is read at mbedtls_pk_info_from_type",
    "mbedtls_rsa_import": "the key's numbers as big integers: no size argument",
    "mbedtls_ecdsa_from_keypair": "copies a key made elsewhere; read where it was made",
    "mbedtls_pkcs5_pbes2": "the scheme, hash and cost are inside the PBES2 parameters' DER",
    "mbedtls_ssl_conf_authmode": "peer-verification mode: not a cryptographic parameter",
    "mbedtls_ssl_set_hs_authmode": "peer-verification mode: not a cryptographic parameter",
    # s2n-tls (dossier 0029): generated with the policy table, each with its reason.
    **s2n_decode.document()["no_parameter"],
    # Botan (dossier 0031): the KB's dotted names as the qualified names calls carry.
    **{
        name.replace(".", "::"): why
        for name, why in _botan_tables()["no_parameter"].items()
    },
    # Qt (dossier 0031): already qualified by the generator.
    **qt_decode.document()["no_parameter"],
}


def is_c_crypto_api(name: str) -> bool:
    """A call that chooses an algorithm or parameter (the knowledge base's decision points), so
    one no rule reads is a gap worth listing -- not `EVP_DigestUpdate`, which uses a context, nor
    the generic ctrl dispatchers, whose decision-point macros all have rules (API coverage), nor
    a decision point that carries no parameter (`NO_PARAMETER`)."""
    c_name = normalise(name)
    decisions = (
        OPENSSL_DECISIONS
        | WINDOWS_DECISIONS
        | _mbedtls("decisions")
        | _liboqs("decisions")
        | _sodium("decisions")
        | _s2n("decisions")
        | _nss("decisions")
        | _botan("decisions")
        | _qt("decisions")
    )
    return c_name in decisions and c_name not in NO_PARAMETER


@dataclass(frozen=True)
class CImports:
    imported: frozenset[str]  # crypto API this binary calls into another module for
    defined: frozenset[str]  # crypto API this binary contains (the library, or a static link)
    libraries: tuple[str, ...] = ()  # ELF DT_NEEDED / PE DLLs: which library builds it uses

    @property
    def abi(self) -> frozenset[str]:
        """The library release families the imported libraries' sonames name (dossier 0022:
        `mbedtls-3.6`), which pick the release-specific rules."""
        return (
            mbedtls_tables.family_tags(self.libraries)
            | liboqs_tables.family_tags(self.libraries)
            | sodium_tables.family_tags(self.libraries)
        )


def c_crypto_imports(data: bytes) -> CImports | None:
    """The crypto API names an ELF, PE or Mach-O image imports and defines; None for anything
    else (archives, bytecode, non-binaries)."""
    image = read_image(data)
    if image is None:
        table = symbol_table(data)
        if table.source != "macho":
            return None
        return CImports(
            frozenset(n for n in map(normalise, table.names) if n in api_names()), frozenset()
        )
    if image.format is ImageFormat.ELF:
        symbols = image.symtab + image.dynsym
        imported = {normalise(s.name) for s in symbols if s.name and not s.is_defined_here}
        defined = {normalise(s.name) for s in symbols if s.name and s.is_defined_here}
    else:
        imported = {normalise(n) for n in image.imported_names}
        defined = {normalise(e.name) for e in image.exports}
    names = api_names()
    return CImports(frozenset(imported & names), frozenset(defined & names), image.needed_libraries)
