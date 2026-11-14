"""Fetch upstream knowledge-base snapshots into `vendor/<source>/<date>/`.

Run by hand only. The package and tests never use the network.

Each snapshot gets a `MANIFEST.toml` with each file's URL, fetch date,
SHA-256 and licence. `tests/test_vendor_snapshots.py` checks the hashes
offline; the `snapshot-drift` CI job re-fetches and reports upstream changes.

Usage:
    python scripts/vendor_fetch.py                 # fetch every source
    python scripts/vendor_fetch.py std-curves      # one source
    python scripts/vendor_fetch.py --check         # re-fetch, diff, do not write
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

VENDOR_ROOT = Path(__file__).resolve().parent.parent / "vendor"
USER_AGENT = "cbom-binary-scanner vendor_fetch (knowledge-base snapshot)"
TIMEOUT_SECONDS = 60

# std-curves stores one `curves.json` per standardisation body. Listed
# explicitly rather than discovered through the GitHub API so a fetch is
# reproducible from this file alone, and so a new upstream category is a
# visible diff here rather than a silent change in what we vendor.
_STD_CURVE_CATEGORIES = (
    "anssi",
    "bls",
    "bn",
    "brainpool",
    "gost",
    "mnt",
    "nist",
    "nums",
    "oakley",
    "oscaa",
    "other",
    "secg",
    "wtls",
    "x962",
    "x963",
)


_CAPA_RAW = "https://raw.githubusercontent.com/mandiant/capa-rules/master/"

# The importable subset, chosen by the survey recorded in
# docs/plans/phase-c-d-research-dossier.md: rules carrying `api:` names or
# `bytes:` constant tables. A rule whose only features are mnemonics or
# basic-block characteristics is deliberately absent — it would vendor bytes
# nothing here can read.
_CAPA_IMPORTABLE_RULES: tuple[tuple[str, str], ...] = (
    (
        "encrypt-data-using-blowfish",
        "data-manipulation/encryption/blowfish/encrypt-data-using-blowfish.yml",
    ),
    (
        "encrypt-data-using-camellia",
        "data-manipulation/encryption/camellia/encrypt-data-using-camellia.yml",
    ),
    ("encrypt-data-using-des", "data-manipulation/encryption/des/encrypt-data-using-des.yml"),
    (
        "encrypt-data-using-skipjack",
        "data-manipulation/encryption/skipjack/encrypt-data-using-skipjack.yml",
    ),
    (
        "encrypt-data-using-sosemanuk",
        "data-manipulation/encryption/sosemanuk/encrypt-data-using-sosemanuk.yml",
    ),
    (
        "encrypt-data-using-twofish",
        "data-manipulation/encryption/twofish/encrypt-data-using-twofish.yml",
    ),
    (
        "encrypt-or-decrypt-via-wincrypt",
        "data-manipulation/encryption/encrypt-or-decrypt-via-wincrypt.yml",
    ),
    (
        "create-new-key-via-cryptacquirecontext",
        "data-manipulation/encryption/create-new-key-via-cryptacquirecontext.yml",
    ),
    ("import-public-key", "data-manipulation/encryption/import-public-key.yml"),
    (
        "encrypt-data-using-aes-via-dotnet",
        "data-manipulation/encryption/aes/encrypt-data-using-aes-via-dotnet.yml",
    ),
    (
        "encrypt-data-using-aes-via-winapi",
        "data-manipulation/encryption/aes/encrypt-data-using-aes-via-winapi.yml",
    ),
    ("reference-public-rsa-key", "data-manipulation/encryption/rsa/reference-public-rsa-key.yml"),
)


@dataclass(frozen=True)
class Source:
    """One upstream source. `license_note` is shown for review (GPLv2 rule sets are excluded)."""

    name: str
    license_note: str
    why: str
    files: tuple[tuple[str, str], ...] = field(default_factory=tuple)  # (relative path, URL)
    derived: tuple[DerivedFile, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DerivedFile:
    """A snapshot file derived from a pinned upstream input (e.g. a provider jar).

    The manifest records both the input's and the output's SHA-256.
    """

    path: str
    url: str
    derive: Callable[[bytes], bytes]
    method: str  # where the derivation is defined, for the manifest


# Lists a JCA provider's registrations: one line per service, `type<TAB>name`
# for an implementation and `type<TAB>alias<TAB>target` for an alias. Run
# with the JDK against the provider jar at vendor time only — the scanner
# never executes it.
_JCA_DUMP_JAVA = """
import java.security.Provider;
import java.util.TreeSet;
public class JcaDump {
  public static void main(String[] a) throws Exception {
    Provider p = (Provider) Class.forName(a[0]).getDeclaredConstructor().newInstance();
    TreeSet<String> out = new TreeSet<>();
    for (Object k : p.keySet()) {
      String key = k.toString();
      if (key.contains(" ")) continue; // attributes, not services
      if (key.startsWith("Alg.Alias.")) {
        String rest = key.substring(10); int dot = rest.indexOf('.');
        if (dot > 0) out.add(rest.substring(0, dot) + "\\t" + rest.substring(dot + 1)
                             + "\\t" + p.getProperty(key));
      } else { int dot = key.indexOf('.');
        if (dot > 0) out.add(key.substring(0, dot) + "\\t" + key.substring(dot + 1)); }
    }
    for (String line : out) System.out.println(line);
  }
}
"""


def _dump_jca_provider(provider_class: str) -> Callable[[bytes], bytes]:
    def derive(jar: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as scratch:
            jar_path = Path(scratch) / "provider.jar"
            jar_path.write_bytes(jar)
            source = Path(scratch) / "JcaDump.java"
            source.write_text(_JCA_DUMP_JAVA, encoding="utf-8")
            completed = subprocess.run(  # noqa: S603 — fixed argv, vendor-time developer tool
                ["java", "-cp", str(jar_path), str(source), provider_class],  # noqa: S607
                capture_output=True,
                check=True,
            )
        return completed.stdout.replace(b"\r\n", b"\n")

    return derive


def _zip_member(member: str) -> Callable[[bytes], bytes]:
    """One file out of an upstream zip, byte for byte (line endings normalised)."""

    def derive(archive: bytes) -> bytes:
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            return zipped.read(member).replace(b"\r\n", b"\n")

    return derive


def _zip_tree(prefix: str, suffix: str) -> Callable[[bytes], bytes]:
    """Every file under `prefix` ending in `suffix` from a GitHub source archive (its top folder
    `<repo>-<sha>/` dropped), concatenated in path order, each after a `==== <path> ====` line.
    One reproducible file instead of hundreds (line endings normalised)."""

    def derive(archive: bytes) -> bytes:
        out = []
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            members = {n.split("/", 1)[1]: n for n in zipped.namelist() if "/" in n}
            for path in sorted(members):
                if path.startswith(prefix) and path.endswith(suffix):
                    body = zipped.read(members[path]).replace(b"\r\n", b"\n")
                    out.append(f"==== {path} ====\n".encode())
                    out.append(body if body.endswith(b"\n") else body + b"\n")
        return b"".join(out)

    return derive


def _zip_named(names: frozenset[str], prefix: str = "") -> Callable[[bytes], bytes]:
    """Every file under `prefix` whose base name is in `names`, from a GitHub source archive,
    concatenated in path order after `==== <path> ====` lines -- for headers a project moves
    between directories across releases (Botan's x25519 / ed25519). Line endings normalised."""

    def derive(archive: bytes) -> bytes:
        out = []
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            members = {n.split("/", 1)[1]: n for n in zipped.namelist() if "/" in n}
            for path in sorted(members):
                if path.startswith(prefix) and path.rsplit("/", 1)[-1] in names:
                    body = zipped.read(members[path]).replace(b"\r\n", b"\n")
                    out.append(f"==== {path} ====\n".encode())
                    out.append(body if body.endswith(b"\n") else body + b"\n")
        return b"".join(out)

    return derive


def _jar_tree(prefixes: tuple[str, ...], suffix: str = ".java") -> Callable[[bytes], bytes]:
    """Every member of a Maven sources jar under one of `prefixes` ending in `suffix`, in path
    order after `==== <path> ====` lines (a jar has no top folder to drop, unlike a GitHub
    archive). Line endings normalised. A prefix written `re:<pattern>` matches the whole path
    instead (Tink: only its key managers and parameters classes, not every file of a package)."""
    plain = tuple(x for x in prefixes if not x.startswith("re:"))
    patterns = [re.compile(x.removeprefix("re:")) for x in prefixes if x.startswith("re:")]

    def keep(path: str) -> bool:
        return path.startswith(plain) or any(r.fullmatch(path) for r in patterns)

    def derive(archive: bytes) -> bytes:
        out = []
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            for path in sorted(zipped.namelist()):
                if keep(path) and path.endswith(suffix):
                    body = zipped.read(path).replace(b"\r\n", b"\n")
                    out.append(f"==== {path} ====\n".encode())
                    out.append(body if body.endswith(b"\n") else body + b"\n")
        return b"".join(out)

    return derive


def _tgz_named(names: tuple[str, ...]) -> Callable[[bytes], bytes]:
    """The files `names` (paths below the archive's top folder) of an npm `.tgz`, in the given
    order after `==== <path> ====` lines; one alone (a licence) byte for byte. Line endings
    normalised."""

    def derive(archive: bytes) -> bytes:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            members = {
                m.name.split("/", 1)[1]: m for m in tar.getmembers() if m.isfile() and "/" in m.name
            }
            out = []
            for name in names:
                handle = tar.extractfile(members[name])
                assert handle is not None
                body = handle.read().replace(b"\r\n", b"\n")
                if len(names) > 1:
                    out.append(f"==== {name} ====\n".encode())
                out.append(body if body.endswith(b"\n") else body + b"\n")
        return b"".join(out)

    return derive


def _csv_rows(keep: Callable[[dict[str, str]], bool]) -> Callable[[bytes], bytes]:
    """The rows of a CSV that `keep` accepts, header first (line endings normalised)."""

    def derive(text: bytes) -> bytes:
        rows = list(csv.reader(io.StringIO(text.decode("utf-8").replace("\r\n", "\n"))))
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(rows[0])
        writer.writerows(r for r in rows[1:] if keep(dict(zip(rows[0], r, strict=False))))
        return out.getvalue().encode("utf-8")

    return derive


def _lines_starting(prefix: str) -> Callable[[bytes], bytes]:
    """The upstream text's lines that start with `prefix`, in order (line endings normalised)."""

    def derive(text: bytes) -> bytes:
        lines = text.replace(b"\r\n", b"\n").split(b"\n")
        return b"".join(line + b"\n" for line in lines if line.startswith(prefix.encode()))

    return derive


# PQCA/sonar-cryptography's Go detection rules, pinned to one commit so a
# re-fetch is reproducible (the repository's main moves). Dossier 0019 validated
# this commit against Go's own API listings.
_SONAR_CRYPTO_COMMIT = "bee9964351f4d6245e30ca1c6f252684e354951a"
_SONAR_GO_RULES = (
    "GoCryptoAES",
    "GoCryptoCipherModes",
    "GoCryptoDES",
    "GoCryptoDSA",
    "GoCryptoECDH",
    "GoCryptoECDSA",
    "GoCryptoEd25519",
    "GoCryptoElliptic",
    "GoCryptoHKDF",
    "GoCryptoHMAC",
    "GoCryptoHash",
    "GoCryptoMD5",
    "GoCryptoMLKEM",
    "GoCryptoPBKDF2",
    "GoCryptoRC4",
    "GoCryptoRSA",
    "GoCryptoRand",
    "GoCryptoSHA1",
    "GoCryptoSHA256",
    "GoCryptoSHA3",
    "GoCryptoSHA512",
    "GoCryptoTLS",
)
_SONAR_GO_RULES_URL = (
    f"https://raw.githubusercontent.com/PQCA/sonar-cryptography/{_SONAR_CRYPTO_COMMIT}/"
    "go/src/main/java/com/ibm/plugin/rules/detection/gocrypto/{name}.java"
)

# Go's public API, one file per release (api/go1.txt is Go 1.0; each later file
# lists only what that release added). Filtered to the crypto packages: the full
# go1.txt alone is ~1.7 MB of unrelated API.
_GO_API_TAG = "go1.25.3"
_GO_API_RELEASES = ("go1", *(f"go1.{minor}" for minor in range(1, 26)))
# The Go versions whose crypto constants and TLS defaults the decoders are built from.
_GO_SOURCE_TAGS = ("go1.24.6", "go1.25.3")
_GO_SOURCE_FILES = (
    "crypto/crypto.go",
    "crypto/tls/common.go",
    "crypto/tls/cipher_suites.go",
    "crypto/tls/defaults.go",
)
# Go modules outside the standard library that go_rules.toml names: (module path, GitHub repo,
# tag, files declaring the ruled functions). x/crypto is pinned to the release the rules were
# checked against by hand; each JWT major version the rules name is pinned to its latest tag.
_JWT_FILES = ("token.go", "parser.go", "signing_method.go")
_GO_THIRDPARTY: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "golang.org/x/crypto",
        "golang/crypto",
        "v0.58.0",
        (
            "argon2/argon2.go",
            "bcrypt/bcrypt.go",
            "blake2b/blake2b.go",
            "blake2s/blake2s.go",
            "blowfish/cipher.go",
            "cast5/cast5.go",
            "chacha20/chacha_generic.go",
            "chacha20poly1305/chacha20poly1305.go",
            "chacha20poly1305/xchacha20poly1305.go",
            "ed25519/ed25519.go",
            "hkdf/hkdf.go",
            "md4/md4.go",
            "nacl/box/box.go",
            "pbkdf2/pbkdf2.go",
            "ripemd160/ripemd160.go",
            "scrypt/scrypt.go",
            "sha3/hashes.go",
            "sha3/legacy_hash.go",
            "sha3/shake.go",
            "twofish/twofish.go",
            "xts/xts.go",
        ),
    ),
    ("github.com/golang-jwt/jwt/v5", "golang-jwt/jwt", "v5.3.1", _JWT_FILES),
    ("github.com/golang-jwt/jwt/v4", "golang-jwt/jwt", "v4.5.2", _JWT_FILES),
    ("github.com/golang-jwt/jwt", "golang-jwt/jwt", "v3.2.2", _JWT_FILES),
    ("github.com/dgrijalva/jwt-go", "dgrijalva/jwt-go", "v3.2.0", _JWT_FILES),
)


# OpenSSL's public headers at the releases the C parameter rules cover (dossier 0020): 1.1.1w,
# the last 1.1 release (where EVP_PKEY_CTX_set_rsa_keygen_bits and friends are macros over
# EVP_PKEY_CTX_ctrl), and 3.5.0 (LTS; most of them real functions). obj_mac.h holds the NID
# numbers a binary passes (415, not NID_X9_62_prime256v1); the others hold the ctrl codes,
# EVP_PKEY ids, padding numbers and TLS version numbers, and say which names are macros.
_OPENSSL_HEADER_TAGS = {"1.1.1w": "OpenSSL_1_1_1w", "3.5.0": "openssl-3.5.0"}
_OPENSSL_HEADERS = (
    "obj_mac.h", "evp.h", "aes.h", "rsa.h", "ec.h", "dh.h", "dsa.h", "kdf.h", "hmac.h",
    "tls1.h", "ssl3.h", "dtls1.h",
)  # fmt: skip


def _openssl_header_files() -> tuple[tuple[str, str], ...]:
    out = []
    for version, tag in _OPENSSL_HEADER_TAGS.items():
        base = f"https://raw.githubusercontent.com/openssl/openssl/{tag}/include/openssl/"
        ssl = "ssl.h" if version.startswith("1.") else "ssl.h.in"  # 3.x generates ssl.h
        out += [(f"{version}/{name}", base + name) for name in (*_OPENSSL_HEADERS, ssl)]
    return tuple(out)


# CPython's opcode tables and magic-number history (dossier 0024): the last release of every 3.x
# line, plus main for the newest magic numbers. PSF-2.0. Read by
# scripts/generate_python_tables.py with `ast` / regular expressions only.
_CPYTHON_TAGS = (
    "v3.0.1", "v3.1.5", "v3.2.6", "v3.3.7", "v3.4.10", "v3.5.10", "v3.6.15", "v3.7.17",
    "v3.8.20", "v3.9.25", "v3.10.22", "v3.11.18", "v3.12.16", "v3.13.18", "v3.14.10", "v3.15.2",
)  # fmt: skip
_CPYTHON_MAIN = "3dee86d70560329437c2e774a1a89a3c57b14119"


def _cpython_table_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com/python/cpython"
    out = []
    for tag in _CPYTHON_TAGS:
        minor = int(tag.split(".")[1])
        paths = (
            ("Lib/opcode.py", "Lib/_opcode_metadata.py",
             "Include/internal/pycore_opcode_metadata.h")
            if minor >= 13
            else ("Lib/opcode.py", "Include/opcode.h")
        )  # fmt: skip
        out += [(f"{tag}/{p}", f"{raw}/{tag}/{p}") for p in paths]
    bootstrap = "Lib/importlib/_bootstrap_external.py"
    out.append((f"v3.12.16/{bootstrap}", f"{raw}/v3.12.16/{bootstrap}"))
    for p in ("Include/internal/pycore_magic_number.h", "LICENSE"):
        out.append((f"{_CPYTHON_MAIN}/{p}", f"{raw}/{_CPYTHON_MAIN}/{p}"))
    return tuple(out)


# mbedTLS's public headers at the latest tag of every release line with its own shared-library
# ABI (dossier 0022): enum values (mbedtls_md_type_t, mbedtls_cipher_type_t ...) and signatures
# change between lines, and the soname a binary imports says which line it uses. 3.6 is taken at
# 3.6.2, the bench's build. From 4.0 the crypto API lives in TF-PSA-Crypto, taken at the commit
# each mbedTLS release pins as its submodule. Dual-licensed Apache-2.0 OR GPL-2.0-or-later; used
# under Apache-2.0 (the user's decision, 2026-11-05).
_MBEDTLS_TAGS = (
    "2.16.12", "2.28.10", "3.0.0", "3.1.0", "3.2.1", "3.3.0", "3.4.1", "3.5.2", "3.6.2",
    "4.0.0", "4.1.1", "4.2.0",
)  # fmt: skip
_MBEDTLS_HEADERS = (
    "aes", "aria", "camellia", "ccm", "chacha20", "chachapoly", "cipher", "cmac", "des", "ecdh",
    "ecdsa", "ecp", "gcm", "hkdf", "lms", "md", "md5", "nist_kw", "pk", "pkcs5", "pkcs12", "rsa",
    "sha1", "sha256", "sha3", "sha512", "ssl", "ssl_ciphersuites", "ctr_drbg", "hmac_drbg",
    "config", "mbedtls_config", "md2", "md4", "ripemd160",
)  # fmt: skip
_PSA_HEADERS = ("crypto", "crypto_values", "crypto_struct", "crypto_types", "crypto_extra")
# Headers a line does not have (checked with `git ls-tree` at each tag): lms.h from 3.3, sha3.h
# from 3.5, config.h renamed mbedtls_config.h in 3.0, md2.h / md4.h removed in 3.0, PSA from
# 2.28; 4.x keeps only TLS headers.
_MBEDTLS_ABSENT = {
    "2.16.12": {"lms", "sha3", "mbedtls_config", *(f"psa/{h}" for h in _PSA_HEADERS)},
    "2.28.10": {"lms", "sha3", "mbedtls_config"},
    **{r: {"lms", "sha3", "config", "md2", "md4"} for r in ("3.0.0", "3.1.0", "3.2.1")},
    **{r: {"sha3", "config", "md2", "md4"} for r in ("3.3.0", "3.4.1")},
    **{r: {"config", "md2", "md4"} for r in ("3.5.2", "3.6.2")},
}
_TF_PSA_PINS = {
    "4.0.0": "76920edddcad00ac41b248e12d937b845df7bedb",
    "4.1.1": "a0632be94d883daa0295ac1eabf70359ad94f91b",
    "4.2.0": "73c5da561c8e5253db7b1fb440eda86fde8d8024",
}
_TF_PSA_MBEDTLS_HEADERS = ("md", "pk", "lms", "nist_kw")


def _mbedtls_header_files() -> tuple[tuple[str, str], ...]:
    """`<release>/mbedtls/*.h`, `<release>/psa/*.h`, the CMake file with the sonames, LICENSE;
    for 4.x the TLS headers from mbedTLS and the crypto headers under `tf-psa-crypto/`."""
    out: list[tuple[str, str]] = []
    for release in _MBEDTLS_TAGS:
        base = f"https://raw.githubusercontent.com/Mbed-TLS/mbedtls/v{release}/"
        if release in _TF_PSA_PINS:
            names = [f"mbedtls/{h}" for h in ("ssl", "ssl_ciphersuites", "mbedtls_config")]
            out += [(f"{release}/{n}.h", f"{base}include/{n}.h") for n in names]
            out += [(f"{release}/CMakeLists.txt", base + "CMakeLists.txt")]
            tf = (
                f"https://raw.githubusercontent.com/Mbed-TLS/TF-PSA-Crypto/{_TF_PSA_PINS[release]}/"
            )
            tf_names = [f"mbedtls/{h}" for h in _TF_PSA_MBEDTLS_HEADERS]
            tf_names += [f"psa/{h}" for h in (*_PSA_HEADERS, "crypto_config")]
            out += [(f"{release}/tf-psa-crypto/{n}.h", f"{tf}include/{n}.h") for n in tf_names]
            out += [
                (f"{release}/tf-psa-crypto/CMakeLists.txt", tf + "CMakeLists.txt"),
                (f"{release}/tf-psa-crypto/LICENSE", tf + "LICENSE"),
            ]
        else:
            absent = _MBEDTLS_ABSENT[release]
            names = [f"mbedtls/{h}" for h in _MBEDTLS_HEADERS if h not in absent]
            names += [f"psa/{h}" for h in _PSA_HEADERS if f"psa/{h}" not in absent]
            out += [(f"{release}/{n}.h", f"{base}include/{n}.h") for n in names]
            out += [(f"{release}/CMakeLists.txt", base + "library/CMakeLists.txt")]
        out += [(f"{release}/LICENSE", base + "LICENSE")]
    # mbedTLS's own classification of every PSA algorithm and key type: the decoder's cross-check.
    meta = "tests/suites/test_suite_psa_crypto_metadata.data"
    out += [
        ("3.6.2/test_suite_psa_crypto_metadata.data",
         f"https://raw.githubusercontent.com/Mbed-TLS/mbedtls/v3.6.2/{meta}"),
        ("4.2.0/tf-psa-crypto/test_suite_psa_crypto_metadata.data",
         f"https://raw.githubusercontent.com/Mbed-TLS/TF-PSA-Crypto/{_TF_PSA_PINS['4.2.0']}/{meta}"),
    ]  # fmt: skip
    return tuple(out)


# liboqs (dossier 0025): one tag per soname, plus the second release of each shared soname.
# The algorithm families each tag ships, read from the tag's tree (GitHub git/trees API,
# 2026-11-10); every family has `src/<kind>/<f>/<kind>_<f>.h` and `docs/algorithms/<kind>/<f>.yml`.
_LIBOQS_FAMILIES: dict[str, dict[str, tuple[str, ...]]] = {
    "0.7.2": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ntru", "ntruprime",
                "saber"),
        "sig": ("dilithium", "falcon", "picnic", "rainbow", "sphincs"),
    },
    "0.8.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ntruprime"),
        "sig": ("dilithium", "falcon", "sphincs"),
    },
    "0.9.2": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ntruprime"),
        "sig": ("dilithium", "falcon", "sphincs"),
    },
    "0.10.1": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntruprime"),
        "sig": ("dilithium", "falcon", "ml_dsa", "sphincs"),
    },
    "0.11.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntruprime"),
        "sig": ("cross", "dilithium", "falcon", "mayo", "ml_dsa", "sphincs"),
        "sig_stfl": ("lms", "xmss"),
    },
    "0.12.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntruprime"),
        "sig": ("cross", "dilithium", "falcon", "mayo", "ml_dsa", "sphincs"),
        "sig_stfl": ("lms", "xmss"),
    },
    "0.13.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntruprime"),
        "sig": ("cross", "dilithium", "falcon", "mayo", "ml_dsa", "sphincs", "uov"),
        "sig_stfl": ("lms", "xmss"),
    },
    "0.14.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntruprime"),
        "sig": ("cross", "dilithium", "falcon", "mayo", "ml_dsa", "snova", "sphincs", "uov"),
        "sig_stfl": ("lms", "xmss"),
    },
    "0.15.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntru",
                "ntruprime"),
        "sig": ("cross", "falcon", "mayo", "ml_dsa", "slh_dsa", "snova", "sphincs", "uov"),
        "sig_stfl": ("lms", "xmss"),
    },
    "0.16.0": {
        "kem": ("bike", "classic_mceliece", "frodokem", "hqc", "kyber", "ml_kem", "ntru",
                "ntruprime"),
        "sig": ("cross", "falcon", "mayo", "ml_dsa", "mqom", "slh_dsa", "snova", "uov"),
        "sig_stfl": ("lms", "xmss"),
    },
}  # fmt: skip


def _liboqs_files() -> tuple[tuple[str, str], ...]:
    """`<release>/`: the generic and per-family headers, the per-family algorithm yml, the
    CMake file with the soname, LICENSE.txt."""
    out: list[tuple[str, str]] = []
    for release, kinds in _LIBOQS_FAMILIES.items():
        base = f"https://raw.githubusercontent.com/open-quantum-safe/liboqs/{release}/"
        paths = ["LICENSE.txt", "src/CMakeLists.txt"]
        for kind, families in kinds.items():
            paths.append(f"src/{kind}/{kind}.h")
            for family in families:
                paths += [f"src/{kind}/{family}/{kind}_{family}.h",
                          f"docs/algorithms/{kind}/{family}.yml"]  # fmt: skip
            if "lms" in families:
                paths.append("src/sig_stfl/lms/sig_stfl_lms_wrap.h")
        out += [(f"{release}/{path}", base + path) for path in paths]
    return tuple(out)


# libsodium (dossier 0026): every 1.0.x tag, so the generator can check that the releases sharing
# a soname agree. Tags from 1.0.17 on carry a `-RELEASE` suffix (GitHub tags API, 2026-11-12).
_LIBSODIUM_RELEASES = tuple(f"1.0.{n}" for n in range(23))


def _libsodium_tag(release: str) -> str:
    return release if int(release.rsplit(".", 1)[1]) <= 16 else f"{release}-RELEASE"


def _libsodium_files() -> tuple[tuple[str, str], ...]:
    """`<release>/configure.ac` (libtool version -> soname) and LICENSE at each tag."""
    out: list[tuple[str, str]] = []
    for release in _LIBSODIUM_RELEASES:
        base = f"https://raw.githubusercontent.com/jedisct1/libsodium/{_libsodium_tag(release)}/"
        out += [(f"{release}/{path}", base + path) for path in ("configure.ac", "LICENSE")]
    return tuple(out)


def _libsodium_derived() -> tuple[DerivedFile, ...]:
    """Per tag, from the source archive: every public header in one file, and the two pwhash
    sources whose behaviour the generator encodes (the `_str` default, scrypt's pickparams)."""
    out: list[DerivedFile] = []
    for release in _LIBSODIUM_RELEASES:
        url = (
            f"https://github.com/jedisct1/libsodium/archive/refs/tags/{_libsodium_tag(release)}.zip"
        )
        out += [
            DerivedFile(f"{release}/sodium-headers.h", url,
                        _zip_tree("src/libsodium/include/sodium/", ".h"),
                        "vendor_fetch._zip_tree(src/libsodium/include/sodium/, .h)"),
            DerivedFile(f"{release}/pwhash-sources.c", url,
                        _zip_tree("src/libsodium/crypto_pwhash/", "pwhash.c"),
                        "vendor_fetch._zip_tree(src/libsodium/crypto_pwhash/, pwhash.c)"),
            DerivedFile(f"{release}/pwhash-scrypt-sources.c", url,
                        _zip_tree("src/libsodium/crypto_pwhash/scryptsalsa208sha256/",
                                  "pwhash_scryptsalsa208sha256.c"),
                        "vendor_fetch._zip_tree(src/libsodium/crypto_pwhash/"
                        "scryptsalsa208sha256/, pwhash_scryptsalsa208sha256.c)"),
            DerivedFile(f"{release}/pwhash-argon2-sources.c", url,
                        _zip_tree("src/libsodium/crypto_pwhash/argon2/pwhash_argon2", ".c"),
                        "vendor_fetch._zip_tree(src/libsodium/crypto_pwhash/argon2/"
                        "pwhash_argon2, .c)"),
        ]  # fmt: skip
    return tuple(out)


# The Argon2 reference implementation (dossier 0026): the first tag with `argon2_hash`'s version
# argument and today's context layout, the first with Argon2id, the one every distribution ships.
_ARGON2_TAGS = ("20160406", "20161029", "20190702")


def _argon2_files() -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    for tag in _ARGON2_TAGS:
        base = f"https://raw.githubusercontent.com/P-H-C/phc-winner-argon2/{tag}/"
        paths = ("include/argon2.h", "src/argon2.c", "Makefile", "LICENSE")
        out += [(f"{tag}/{p}", base + p) for p in paths]
    return tuple(out)


# s2n-tls (dossier 0029): the security-policy sources at the last patch of each minor line, and
# the policy-name lines of every tag from v1.3.0 (the aliases' history). Tags from the GitHub
# tags API, 2026-11-12; v1.7.1 was never tagged.
_S2N_FULL = ("v1.3.56", "v1.4.18", "v1.5.27", "v1.6.4", "v1.7.13")
_S2N_LAST_PATCH = {"1.3": 56, "1.4": 18, "1.5": 27, "1.6": 4, "1.7": 13}
_S2N_SOURCES = (
    "tls/s2n_security_policies.c", "tls/s2n_cipher_preferences.c", "tls/s2n_ecc_preferences.c",
    "tls/s2n_kem_preferences.c", "tls/s2n_cipher_suites.c", "tls/s2n_kem.c",
    "crypto/s2n_ecc_evp.c", "CMakeLists.txt", "LICENSE",
)  # fmt: skip


def _s2n_tags() -> tuple[str, ...]:
    tags = [
        f"v{minor}.{patch}" for minor, last in _S2N_LAST_PATCH.items() for patch in range(last + 1)
    ]
    return tuple(t for t in tags if t != "v1.7.1")


def _s2n_files() -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    for tag in _S2N_FULL:
        base = f"https://raw.githubusercontent.com/aws/s2n-tls/{tag}/"
        out += [(f"{tag}/{path}", base + path) for path in _S2N_SOURCES]
    return tuple(out)


def _lines_matching(pattern: str) -> Callable[[bytes], bytes]:
    """The upstream text's lines matching `pattern` (a regex), in order (endings normalised)."""
    compiled = re.compile(pattern.encode())

    def derive(text: bytes) -> bytes:
        lines = text.replace(b"\r\n", b"\n").split(b"\n")
        return b"".join(line + b"\n" for line in lines if compiled.search(line))

    return derive


def _s2n_aliases() -> tuple[DerivedFile, ...]:
    """Per tag, the `{ .version = "<name>", .security_policy = &<policy> ... }` lines."""
    return tuple(
        DerivedFile(
            f"aliases/{tag}.txt",
            f"https://raw.githubusercontent.com/aws/s2n-tls/{tag}/tls/s2n_security_policies.c",
            _lines_matching(r'\.version\s*=\s*"[^"]+"\s*,\s*\.security_policy\s*='),
            "vendor_fetch._lines_matching(the .version / .security_policy table lines)",
        )
        for tag in _s2n_tags()
    )


# NSS (dossier 0030): the headers that hold the numbers its APIs take -- PKCS#11 mechanisms
# (pkcs11t.h, NSS's own in pkcs11n.h), SECOidTag, HASH_HashType, TLS suite ids and versions, SSL
# options -- at 3.28 (oldest of the current layout), 3.79, 3.98 (Ubuntu 24.04), 3.101 (ESR) and
# 3.133 (newest RTM tag, 2026-11-12). MPL-2.0: the files are kept with their notices (COPYING).
_NSS_TAGS = ("NSS_3_28_RTM", "NSS_3_79_RTM", "NSS_3_98_RTM", "NSS_3_101_RTM", "NSS_3_133_RTM")
_NSS_HEADERS = (
    "lib/util/secoidt.h", "lib/util/hasht.h", "lib/util/pkcs11t.h", "lib/util/pkcs11n.h",
    "lib/ssl/sslproto.h", "lib/ssl/ssl.h", "lib/ssl/sslt.h", "lib/pk11wrap/pk11pub.h",
    "lib/cryptohi/keythi.h", "lib/cryptohi/cryptohi.h", "lib/cryptohi/keyhi.h",
    "lib/cryptohi/sechash.h", "COPYING",
)  # fmt: skip


def _nss_files() -> tuple[tuple[str, str], ...]:
    return tuple(
        (f"{tag}/{path}", f"https://raw.githubusercontent.com/mozilla/nss/{tag}/{path}")
        for tag in _NSS_TAGS
        for path in _NSS_HEADERS
    )


# Botan 3 (dossier 0031): the headers of the classes the C++ rules read, from each tag's source
# archive (their directories move between releases), and the licence. BSD-2-Clause.
_BOTAN_TAGS = ("3.0.0", "3.4.0", "3.6.1", "3.10.0", "3.14.1")
_BOTAN_HEADERS = frozenset({
    "block_cipher.h", "stream_cipher.h", "cipher_mode.h", "aead.h", "hash.h", "mac.h", "kdf.h",
    "pbkdf.h", "pwdhash.h", "pbkdf2.h", "argon2.h", "scrypt.h", "ec_group.h", "pk_algs.h",
    "pubkey.h", "rsa.h", "dh.h", "dsa.h", "ecdsa.h", "ecdh.h", "ed25519.h", "x25519.h",
    "curve25519.h", "auto_rng.h", "system_rng.h",
})  # fmt: skip


def _botan_files() -> tuple[tuple[str, str], ...]:
    return tuple(
        (
            f"{tag}/license.txt",
            f"https://raw.githubusercontent.com/randombit/botan/{tag}/license.txt",
        )
        for tag in _BOTAN_TAGS
    )


def _botan_derived() -> tuple[DerivedFile, ...]:
    return tuple(
        DerivedFile(
            f"{tag}/botan-headers.h",
            f"https://github.com/randombit/botan/archive/refs/tags/{tag}.zip",
            _zip_named(_BOTAN_HEADERS, "src/lib/"),
            "vendor_fetch._zip_named(_BOTAN_HEADERS, src/lib/)",
        )
        for tag in _BOTAN_TAGS
    )


# JVM / .NET libraries (dossier 0033): each library's own sources at pinned releases, from Maven
# Central's `-sources.jar`, only the packages whose classes the rules read, and the licence. The
# rules' argument positions and meanings come from these declarations and their code.
_MAVEN = "https://repo1.maven.org/maven2"
_JVM_LIBRARY_SOURCES: dict[str, tuple[str, tuple[str, ...], tuple[str, ...], str]] = {
    # name -> (Maven path, releases, package prefixes, licence). The licence is a URL with
    # {release} (the project at the release tag: not every sources jar carries one, Spring
    # 5.8.16), or `jar:<member>` when each release's sources jar does.
    "spring-security-crypto": (
        "org/springframework/security/spring-security-crypto",
        ("5.8.16", "6.5.11", "7.1.2"),
        tuple(f"org/springframework/security/crypto/{p}/"
              for p in ("argon2", "bcrypt", "scrypt", "password", "encrypt")),
        "https://raw.githubusercontent.com/spring-projects/spring-security/{release}/LICENSE.txt",
    ),
    "jasypt": (
        "org/jasypt/jasypt",
        ("1.9.0", "1.9.2", "1.9.3"),
        tuple(f"org/jasypt/{p}/" for p in ("encryption/pbe", "digest", "util/text",
                                           "util/password", "util/digest")),
        "jar:META-INF/LICENSE.txt",
    ),
    "commons-crypto": (
        "org/apache/commons/commons-crypto",
        ("1.1.0", "1.2.0"),  # 1.0.0: no release tag carries its licence
        ("org/apache/commons/crypto/cipher/", "org/apache/commons/crypto/utils/"),
        "https://raw.githubusercontent.com/apache/commons-crypto/rel/commons-crypto-{release}/LICENSE.txt",
    ),
    "nimbus-jose-jwt": (
        "com/nimbusds/nimbus-jose-jwt",
        ("9.37.3", "10.10"),
        ("com/nimbusds/jose/JWSHeader", "com/nimbusds/jose/JWEHeader",
         "com/nimbusds/jose/JWSAlgorithm", "com/nimbusds/jose/JWEAlgorithm",
         "com/nimbusds/jose/Algorithm", "com/nimbusds/jose/Header"),
        "https://bitbucket.org/connect2id/nimbus-jose-jwt/raw/{release}/LICENSE.txt",
    ),
    "jose4j": (
        "org/bitbucket/b_c/jose4j",
        ("0.9.3", "0.9.6"),
        ("org/jose4j/jwx/", "org/jose4j/jws/JsonWebSignature", "org/jose4j/jwe/JsonWebEncryption"),
        "https://bitbucket.org/b_c/jose4j/raw/jose4j-{release}/LICENSE",
    ),
    "tink": (
        "com/google/crypto/tink/tink",
        ("1.13.0", "1.24.0"),
        ("com/google/crypto/tink/KeyTemplates.java", "com/google/crypto/tink/KeysetHandle.java",
         r"re:com/google/crypto/tink/[a-z]+/\w+(KeyManager|Parameters)\.java",
         # the primitives: where each key type reaches its JCA algorithm (the rules' evidence)
         "com/google/crypto/tink/subtle/", "com/google/crypto/tink/aead/internal/",
         "com/google/crypto/tink/mac/internal/"),
        "https://raw.githubusercontent.com/tink-crypto/tink-java/v{release}/LICENSE",
    ),
}  # fmt: skip


def _jvm_library_derived(name: str) -> tuple[DerivedFile, ...]:
    path, releases, prefixes, licence = _JVM_LIBRARY_SOURCES[name]
    artifact = path.rsplit("/", 1)[1]
    out: list[DerivedFile] = []
    for release in releases:
        url = f"{_MAVEN}/{path}/{release}/{artifact}-{release}-sources.jar"
        out.append(
            DerivedFile(
                f"{release}/sources.java",
                url,
                _jar_tree(prefixes),
                "vendor_fetch._jar_tree(the rule packages)",
            )
        )
        if licence.startswith("jar:"):
            member = licence.removeprefix("jar:")
            out.append(
                DerivedFile(
                    f"{release}/LICENSE.txt",
                    url,
                    _zip_member(member),
                    f"vendor_fetch._zip_member({member})",
                )
            )
    return tuple(out)


def _jvm_library_licences(name: str) -> tuple[tuple[str, str], ...]:
    _, releases, _, licence = _JVM_LIBRARY_SOURCES[name]
    if licence.startswith("jar:"):
        return ()  # derived from the sources jar
    return tuple((f"{r}/LICENSE.txt", licence.format(release=r)) for r in releases)


# .NET libraries (dossier 0033): each library's C# sources at pinned release tags from GitHub,
# only the files the rules read, and the licence at the tag.
_DOTNET_LIBRARY_SOURCES: dict[str, tuple[str, tuple[str, ...], str, frozenset[str], str]] = {
    # name -> (GitHub repo, tags, path prefix, file names (empty: every .cs under the prefix),
    #          licence path)
    "nsec": ("ektrah/nsec", ("24.4.0", "26.4.0"), "src/Cryptography/", frozenset(), "LICENSE"),
    "libsodium-core": (
        "ektrah/libsodium-core", ("v1.3.5", "v1.4.0"), "src/Sodium.Core/", frozenset(), "LICENSE"
    ),
    "identitymodel": (
        "AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet",
        ("7.7.1", "8.23.0"),
        "src/Microsoft.IdentityModel.Tokens/",
        frozenset({"SigningCredentials.cs", "EncryptingCredentials.cs", "SecurityAlgorithms.cs"}),
        "LICENSE.txt",
    ),
}  # fmt: skip


def _dotnet_library(name: str) -> tuple[tuple[tuple[str, str], ...], tuple[DerivedFile, ...]]:
    repo, tags, prefix, names, licence = _DOTNET_LIBRARY_SOURCES[name]
    files = tuple(
        (f"{tag}/LICENSE.txt", f"https://raw.githubusercontent.com/{repo}/{tag}/{licence}")
        for tag in tags
    )
    derived = tuple(
        DerivedFile(
            f"{tag}/sources.cs",
            f"https://github.com/{repo}/archive/refs/tags/{tag}.zip",
            _zip_named(names, prefix) if names else _zip_tree(prefix, ".cs"),
            f"vendor_fetch.{'_zip_named' if names else '_zip_tree'}({prefix})",
        )
        for tag in tags
    )
    return files, derived


# Node's crypto API as declared in DefinitelyTyped's `@types/node` (MIT): every overload's
# parameter names, the options interfaces and their JSDoc (dossier 0034). One release per
# active Node line.
_TYPES_NODE = ("18.19.130", "20.19.43", "22.20.5", "24.19.2")


# Node's own API documentation (MIT, Node's LICENSE) at the matching release tags: where
# @types/node's JSDoc leaves a unit out (generateKey's `length`), Node's doc says it.
_NODE_DOCS = ("v18.20.8", "v20.19.5", "v22.20.0", "v24.10.0")


def _node_docs_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com/nodejs/node"
    return tuple(
        (f"{tag}/{name}", f"{raw}/{tag}/{path}")
        for tag in _NODE_DOCS
        for name, path in (("crypto.md", "doc/api/crypto.md"), ("tls.md", "doc/api/tls.md"),
                           ("webcrypto.md", "doc/api/webcrypto.md"), ("LICENSE.txt", "LICENSE"))
    )  # fmt: skip


# JavaScript crypto libraries (dossier 0034, milestone 5): each package's own declarations
# (jose and bcryptjs 3 ship theirs; the rest from DefinitelyTyped), at two releases across a
# major version where there is one, with the licence in each package. Read by
# scripts/generate_js_library_rules.py; never at scan time.
_JS_LIBRARY_TYPES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("@types/jsonwebtoken", "8.5.9", ("index.d.ts",)),
    ("@types/jsonwebtoken", "9.0.10", ("index.d.ts",)),
    (
        "jose",
        "5.10.0",
        (
            "dist/types/key/generate_key_pair.d.ts",
            "dist/types/key/generate_secret.d.ts",
            "dist/types/jwt/sign.d.ts",
            "dist/types/jws/compact/sign.d.ts",
            "dist/types/types.d.ts",
        ),
    ),
    (
        "jose",
        "6.2.17",
        (
            "dist/types/key/generate_key_pair.d.ts",
            "dist/types/key/generate_secret.d.ts",
            "dist/types/jwt/sign.d.ts",
            "dist/types/jws/compact/sign.d.ts",
            "dist/types/types.d.ts",
        ),
    ),
    ("@types/crypto-js", "4.1.1", ("index.d.ts",)),
    ("@types/crypto-js", "4.2.2", ("index.d.ts",)),
    ("@types/node-forge", "0.10.10", ("index.d.ts",)),
    ("@types/node-forge", "1.3.14", ("index.d.ts",)),
    ("@types/bcrypt", "5.0.2", ("index.d.ts",)),
    ("@types/bcrypt", "6.0.0", ("index.d.ts",)),
    ("@types/bcryptjs", "2.4.6", ("index.d.ts",)),
    ("bcryptjs", "3.0.3", ("types.d.ts",)),
    ("argon2", "0.31.2", ("argon2.d.ts",)),
    ("argon2", "0.45.2", ("argon2.d.cts",)),
)


def _js_library_types_derived() -> tuple[DerivedFile, ...]:
    out: list[DerivedFile] = []
    for name, version, files in _JS_LIBRARY_TYPES:
        base = name.rsplit("/", 1)[-1]
        url = f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz"
        folder = f"{name.replace('/', '__')}-{version}"
        out.append(DerivedFile(f"{folder}/declarations.d.ts", url, _tgz_named(files),
                               f"vendor_fetch._tgz_named({', '.join(files)})"))  # fmt: skip
        licence = "LICENSE.md" if name == "jose" else "LICENSE"
        out.append(DerivedFile(f"{folder}/LICENSE.txt", url, _tgz_named((licence,)),
                               f"vendor_fetch._tgz_named({licence})"))  # fmt: skip
    return tuple(out)


# PHP crypto libraries (dossier 0034, milestone 5): phpseclib 3 (MIT) and firebase/php-jwt
# (BSD-3-Clause), each at two releases -- the classes' own methods, defaults, constants and
# docblocks. Read by scripts/generate_php_library_rules.py; never at scan time.
_PHPSECLIB_TAGS = ("3.0.43", "3.0.58")
_PHPSECLIB_FILES = (
    "Crypt/RSA.php",
    "Crypt/EC.php",
    "Crypt/Hash.php",
    "Crypt/AES.php",
    "Crypt/Rijndael.php",
    "Crypt/DES.php",
    "Crypt/TripleDES.php",
    "Crypt/Blowfish.php",
    "Crypt/Common/SymmetricKey.php",
    "Crypt/Common/BlockCipher.php",
)
_PHP_JWT_TAGS = ("v6.11.1", "v7.0.2")


def _php_library_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com"
    out = [
        (f"phpseclib-{t}/{f.replace('/', '_')}", f"{raw}/phpseclib/phpseclib/{t}/phpseclib/{f}")
        for t in _PHPSECLIB_TAGS
        for f in _PHPSECLIB_FILES
    ]
    out += [
        (f"phpseclib-{t}/LICENSE", f"{raw}/phpseclib/phpseclib/{t}/LICENSE")
        for t in _PHPSECLIB_TAGS
    ]
    out += [
        (f"php-jwt-{t}/{f}", f"{raw}/firebase/php-jwt/{t}/{path}")
        for t in _PHP_JWT_TAGS
        for f, path in (
            ("JWT.php", "src/JWT.php"),
            ("Key.php", "src/Key.php"),
            ("LICENSE", "LICENSE"),
        )
    ]
    return tuple(out)  # fmt: skip


# Ruby crypto libraries (dossier 0034, milestone 5): ruby-jwt (MIT), bcrypt-ruby (MIT) and
# rbnacl (MIT), each at two releases -- the methods as defined, their defaults and the YARD
# comments that say what each parameter means. Read by scripts/generate_ruby_library_rules.py.
_RUBY_LIBRARIES: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("ruby-jwt", "jwt/ruby-jwt", ("v2.10.3", "v3.3.0"), ("lib/jwt.rb", "LICENSE")),
    (
        "bcrypt-ruby",
        "bcrypt-ruby/bcrypt-ruby",
        ("v3.1.20", "v3.1.22"),
        ("lib/bcrypt/password.rb", "lib/bcrypt/engine.rb", "COPYING"),
    ),
    (
        "rbnacl",
        "RubyCrypto/rbnacl",
        ("v6.0.1", "v7.1.2"),
        ("lib/rbnacl.rb", "lib/rbnacl/password_hash.rb", "LICENSE.txt"),
    ),
)


def _ruby_library_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com"
    return tuple((f"{name}-{tag}/{path.replace('/', '_')}", f"{raw}/{repo}/{tag}/{path}")
                 for name, repo, tags, paths in _RUBY_LIBRARIES
                 for tag in tags for path in paths)  # fmt: skip


def _types_node_derived() -> tuple[DerivedFile, ...]:
    out: list[DerivedFile] = []
    for version in _TYPES_NODE:
        url = f"https://registry.npmjs.org/@types/node/-/node-{version}.tgz"
        out.append(
            DerivedFile(
                f"{version}/declarations.d.ts",
                url,
                _tgz_named(("crypto.d.ts", "tls.d.ts")),
                "vendor_fetch._tgz_named(crypto.d.ts, tls.d.ts)",
            )
        )
        out.append(
            DerivedFile(
                f"{version}/LICENSE.txt",
                url,
                _tgz_named(("LICENSE",)),
                "vendor_fetch._tgz_named(LICENSE)",
            )
        )
    return tuple(out)


# PHP (dossier 0034): php-src's own function stubs (the signatures, defaults and `@cvalue`
# constants each release builds its arginfo from) and ext/sodium's glue at three release tags,
# PHP License 3.01; and the PHP manual pages for the functions read (CC BY 3.0, the PHP
# Documentation Group) at one doc-en commit, as evidence of what each parameter means.
_PHP_TAGS = ("php-8.1.31", "php-8.3.14", "php-8.4.27")
_PHP_SOURCES = (
    "ext/openssl/openssl.stub.php",
    "ext/hash/hash.stub.php",
    "ext/standard/basic_functions.stub.php",
    "ext/sodium/libsodium.stub.php",
    "ext/sodium/libsodium.c",
)
_PHP_DOC_COMMIT = "3e4d4fa6a24d0f04db6fa1f42905653bdd853905"
_PHP_DOC_PAGES = tuple(
    f"reference/{page}.xml"
    for page in (
        *(
            f"openssl/functions/openssl-{f}"
            for f in (
                "encrypt",
                "decrypt",
                "pkey-new",
                "csr-new",
                "pbkdf2",
                "sign",
                "public-encrypt",
                "private-decrypt",
                "digest",
            )
        ),
        "openssl/constants",
        "hash/functions/hash",
        "hash/functions/hash-hmac",
        "hash/functions/hash-pbkdf2",
        "hash/functions/hash-init",
        "password/functions/password-hash",
        "password/constants",
        "strings/functions/crypt",
        "strings/functions/md5",
        "strings/functions/sha1",
        "sodium/functions/sodium-crypto-pwhash",
    )
)


def _php_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com/php"
    files = [
        (f"{tag}/{path.rsplit('/', 1)[1]}", f"{raw}/php-src/{tag}/{path}")
        for tag in _PHP_TAGS
        for path in _PHP_SOURCES
    ]
    files += [(f"{tag}/LICENSE.txt", f"{raw}/php-src/{tag}/LICENSE") for tag in _PHP_TAGS]
    files += [
        (
            f"manual/{page.removeprefix('reference/').replace('/', '__')}",
            f"{raw}/doc-en/{_PHP_DOC_COMMIT}/{page}",
        )
        for page in _PHP_DOC_PAGES
    ]
    files.append(
        ("manual/LICENSE.txt", f"{raw}/doc-base/a331e55094ca170b73357fa461101ffa28e0c617/LICENSE")
    )
    return tuple(files)


# Ruby (dossier 0034): ruby/rbs's signatures for the openssl and digest libraries (each method's
# positional and keyword parameters, with the RDoc Ruby's own sources carry) and ruby/openssl's
# C sources where constants and attribute setters are defined, at two release tags each;
# BSD-2-Clause (either project's BSDL) or Ruby's licence.
_RBS_TAGS = ("v3.4.4", "v4.2.0")
_RUBY_OPENSSL_TAGS = ("v3.3.0", "v4.0.2")
_RUBY_OPENSSL_SOURCES = (
    "lib/openssl/pkey.rb",
    "ext/openssl/ossl_pkey_rsa.c",
    "ext/openssl/ossl_ssl.c",
    "ext/openssl/ossl_kdf.c",
    "ext/openssl/ossl_cipher.c",
)


def _ruby_files() -> tuple[tuple[str, str], ...]:
    raw = "https://raw.githubusercontent.com/ruby"
    files = [
        (f"rbs-{tag}/{lib}.rbs", f"{raw}/rbs/{tag}/stdlib/{lib}/0/{lib}.rbs")
        for tag in _RBS_TAGS
        for lib in ("openssl", "digest")
    ]
    files += [(f"rbs-{tag}/BSDL", f"{raw}/rbs/{tag}/BSDL") for tag in _RBS_TAGS]
    files += [
        (f"openssl-{tag}/{path.rsplit('/', 1)[1]}", f"{raw}/openssl/{tag}/{path}")
        for tag in _RUBY_OPENSSL_TAGS
        for path in _RUBY_OPENSSL_SOURCES
    ]
    files += [(f"openssl-{tag}/BSDL", f"{raw}/openssl/{tag}/BSDL") for tag in _RUBY_OPENSSL_TAGS]
    return tuple(files)


# The QuantShield source-scanner knowledge base (the user's own earlier work, a private
# repository): per-library crypto API specs with each API's role, argument-position tables
# checked against real headers, TLS group aliases. Read with `git show` at one commit, so the
# snapshot is reproducible; $QS_KB_REPO points at a clone (default: the author's checkout).
_QS_KB_COMMIT = "cd86e31c9edf63af440a522db5497bb0a5df9b8b"
_QS_KB_REPO = os.environ.get("QS_KB_REPO", "E:/QuantShield-Code-Scanner")
# Only what a generator reads, each with its licence checked in the workstream's dossier: rows
# derived from GPL / LGPL library headers (wolfSSL, GnuTLS, libgcrypt, Nettle, the kernel) stay
# out of the tree. W1 (dossier 0020): OpenSSL's API roles and the TLS group-name aliases.
_QS_KB_FILES = (
    "C/crypto_api_spec/openssl_crypto_api_spec.csv",
    "common/tls_groups.csv",
    # W2 (dossier 0021): derived from mingw-w64's public-domain headers (the KB's NOTES.md).
    "C/crypto_api_spec/windows_cng_crypto_api_spec.csv",
    "C/crypto_api_spec/windows_cryptoapi_crypto_api_spec.csv",
    "C/crypto_api_spec/windows_schannel_crypto_api_spec.csv",
    # W3 (dossier 0022): mbedTLS (Apache-2.0 OR GPL-2.0-or-later, taken under Apache-2.0).
    "C/crypto_api_spec/mbedtls_crypto_api_spec.csv",
    "C/crypto_api_spec/mbedtls_psa_crypto_api_spec.csv",
    # W3 (dossier 0025): liboqs (MIT).
    "C/crypto_api_spec/liboqs_crypto_api_spec.csv",
    # W3 (dossier 0026): libsodium (ISC) and libargon2 (CC0-1.0 OR Apache-2.0, as Apache-2.0).
    "C/crypto_api_spec/libsodium_crypto_api_spec.csv",
    "C/crypto_api_spec/libargon2_crypto_api_spec.csv",
    "common/kdf_cost_arguments.csv",
    # W3 (dossier 0029): s2n-tls (Apache-2.0).
    "C/crypto_api_spec/s2n_crypto_api_spec.csv",
    # W3 (dossier 0030): NSS (MPL-2.0, vendored with notices).
    "C/crypto_api_spec/nss_crypto_api_spec.csv",
    # W4 (dossier 0031): Botan (BSD-2-Clause). Qt's rows (LGPL / GPL headers) stay out.
    "Cpp/crypto_api_spec/botan_crypto_api_spec.csv",
)

# mingw-w64's Windows SDK headers for the W2 rules (dossier 0021): the CALG_* compositions,
# BCRYPT_* / NCRYPT_* identifier strings, SP_PROT_* bits, SCHANNEL_CRED's fields. Each of these
# files states it "has no copyright assigned and is placed in the Public Domain".
_MINGW_TAG = "v12.0.0"
_MINGW_HEADERS = ("wincrypt.h", "bcrypt.h", "ncrypt.h", "schannel.h", "sspi.h")


def _qs_kb_url(path: str) -> str:
    return f"git:{_QS_KB_REPO}@{_QS_KB_COMMIT}:joern-scanner/knowledge_base/{path}"


# Dossier 0024: the KB's Python decision points for the libraries whose licences permit it.
# paramiko (LGPL-2.1) and jwcrypto (LGPL-3.0) are left out (decision 1); `raw_sources` too.
_KB_PYTHON_LIBRARIES = (
    "argon2-cffi", "authlib", "bcrypt", "cryptography", "ecdsa", "josepy", "liboqs-python",
    "m2crypto", "passlib", "pgpy", "pycryptodome", "pyjwt", "pynacl", "pyopenssl", "pysodium",
    "python-gnupg", "python-jose", "rsa", "stdlib", "tink",
)  # fmt: skip


# W4 (dossier 0023): managed-code API knowledge, each pinned to one commit.
_SONAR_JAVA_COMMIT = "bee9964351f4d6245e30ca1c6f252684e354951a"  # cbomkit/sonar-cryptography
_CRYSL_COMMIT = "d4440624fa0aa3070cdc4b1ffea242d9d07a001b"  # CROSSINGTUD/Crypto-API-Rules
_CRYSL_RULE_SETS = ("JavaCryptographicArchitecture", "BouncyCastle-JCA", "BouncyCastle", "Tink")
_CODEQL_COMMIT = "07502a696c4bcc496f12e0ef0c0f3ef3b56523c6"  # github/codeql
# The KB's Java rows for libraries whose API facts may enter the tree (dossier 0023, decision 2):
# jdk_internal (provider-internal sun.security.*) is left out; a constant (static field) is a
# value, not a call. Decision points are the coverage denominator; events complete the API
# surface the generated rules are validated against.
_KB_JAVA_LIBRARIES = frozenset(
    {
        "jdk_crypto_core", "javax_xml_crypto", "android-keystore", "bouncycastle", "spongycastle",
        "tink", "conscrypt", "nimbus-jose-jwt", "jose4j", "jasypt", "spring-security-crypto",
        "apache-xmlsec", "commons-crypto",
    }
)  # fmt: skip


def _kb_java_row(row: dict[str, str]) -> bool:
    """A call (decision point or event) of a kept library; constants are values, not calls."""
    return row.get("library") in _KB_JAVA_LIBRARIES and row.get("category") != "constant"


_CAVP_TDES_KAT = (
    "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/"
    "documents/des/KAT_TDES.zip"
)


SOURCES: tuple[Source, ...] = (
    Source(
        name="libressl-symbols",
        license_note=(
            "LibreSSL: ISC for LibreSSL additions, OpenSSL + SSLeay licences for inherited "
            "code (COPYING, read 2026-10-03); a list of exported names"
        ),
        why=(
            "W1 export manifest for LibreSSL's libcrypto: every exported symbol, the "
            "'documented' view the corpus harvest is labelled against (dossier 0011). Pinned "
            "to the last commit touching the file, since the openbsd mirror does not tag "
            "LibreSSL releases."
        ),
        files=(
            (
                "Symbols.list",
                "https://raw.githubusercontent.com/libressl/openbsd/"
                "f77c42a93e09c937696f65c6aefd2b3120a20cff/src/lib/libcrypto/Symbols.list",
            ),
            ("COPYING", "https://raw.githubusercontent.com/libressl/portable/v4.3.2/COPYING"),
        ),
    ),
    Source(
        name="libsodium-symbols",
        license_note="ISC (libsodium LICENSE, read 2026-10-03)",
        why=(
            "W1 export manifest for libsodium: the exported-symbol list its own build ships "
            "for the Emscripten target, at the corpus's pinned release tag."
        ),
        files=(
            (
                "emscripten-symbols.def",
                "https://raw.githubusercontent.com/jedisct1/libsodium/1.0.20-RELEASE/"
                "dist-build/emscripten-symbols.def",
            ),
            (
                "LICENSE",
                "https://raw.githubusercontent.com/jedisct1/libsodium/1.0.20-RELEASE/LICENSE",
            ),
        ),
    ),
    Source(
        name="nist-transition-docs",
        license_note="US-government works, public domain (17 U.S.C. 105)",
        why=(
            "W2 verdict sources (dossier 0011): NIST IR 8547 ipd Tables 1-7 (quantum-"
            "vulnerable families and transition dates, PQC categories, block-cipher and "
            "hash categories), SP 800-131A Rev. 2 Table 1 (TDEA, SKIPJACK status) and SP "
            "800-57 Pt 1 Rev. 5 Table 2 (ECC strength by field size)."
        ),
        files=(
            (
                "NIST.IR.8547.ipd.pdf",
                "https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf",
            ),
            (
                "NIST.SP.800-131Ar2.pdf",
                "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf",
            ),
            (
                "NIST.SP.800-57pt1r5.pdf",
                "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf",
            ),
        ),
    ),
    Source(
        name="cyclonedx-cryptography-defs",
        license_note="Apache-2.0 (CycloneDX/specification)",
        why=(
            "Tier 1 identity: ~180 algorithm families with standardisation references, "
            "variant naming patterns and primitive types; ~400 curves with OID, form and "
            "cross-standard aliases. Supersedes the names-only enums vendored into "
            "cbom/cyclonedx_registry_data.py."
        ),
        files=(
            (
                "cryptography-defs.json",
                "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/cryptography-defs.json",
            ),
            (
                "cryptography-defs.schema.json",
                "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/cryptography-defs.schema.json",
            ),
        ),
    ),
    Source(
        name="std-curves",
        license_note="MIT (J08nY/std-curves)",
        why=(
            "Tier 2 parameters: per-curve field prime, a/b coefficients, generator, order "
            "and cofactor — exactly what native/bignum_scanner.py (N3b) matches on. "
            "CycloneDX's own curve registry derives from this database, so Tier 1 and "
            "Tier 2 agree by construction."
        ),
        files=(
            (
                "schema.json",
                "https://raw.githubusercontent.com/J08nY/std-curves/master/schema.json",
            ),
            *(
                (
                    f"{category}/curves.json",
                    f"https://raw.githubusercontent.com/J08nY/std-curves/data/{category}/curves.json",
                )
                for category in _STD_CURVE_CATEGORIES
            ),
        ),
    ),
    Source(
        name="openssl-des-spr",
        license_note="Apache-2.0 (OpenSSL 3.x)",
        why=(
            "Tier 3 constants for DES, which cannot be derived: implementations do not "
            "embed FIPS 46-3's published S-boxes (measured: 0 of 84 corpus artifacts). "
            "They embed a preprocessed table folding the S-box lookup together with the "
            "P permutation, and OpenSSL publishes exactly that table. Verified present, "
            "verbatim and little-endian, in both OpenSSL and BoringSSL corpus builds."
        ),
        files=(
            (
                "spr.h",
                "https://raw.githubusercontent.com/openssl/openssl/master/crypto/des/spr.h",
            ),
        ),
    ),
    Source(
        name="go-crypto-des",
        license_note="BSD-3-Clause (The Go Authors)",
        why=(
            "Tier 3 constants for DES in the standard's own layout: Go's crypto/des keeps "
            "FIPS 46-3's S-boxes as `sBoxes [8][4][16]uint8`, and every Go binary that links "
            "DES (gc or gccgo) carries those 512 bytes — the form OpenSSL's composed table "
            "does not cover. const.go also holds the permutations and key schedule, so the "
            "generator can run DES on the vendored tables against NIST known answers before "
            "trusting the S-boxes. Pinned to a release tag, not master."
        ),
        files=(
            (
                "const.go",
                "https://raw.githubusercontent.com/golang/go/go1.23.12/src/crypto/des/const.go",
            ),
            ("LICENSE", "https://raw.githubusercontent.com/golang/go/go1.23.12/LICENSE"),
        ),
    ),
    Source(
        name="lief-licence",
        license_note="Apache-2.0 (LIEF, Quarkslab)",
        why=(
            "The licence of the binary-format library the scanner requires (native/"
            "image_lief.py, dossier 0016), recorded from the project's own LICENSE at the "
            "pinned release rather than from PyPI metadata — the wheel ships no LICENSE file."
        ),
        files=(("LICENSE", "https://raw.githubusercontent.com/lief-project/LIEF/1.0.0/LICENSE"),),
    ),
    Source(
        name="dotnet-runtime-bundle",
        license_note="MIT (.NET Foundation and Contributors)",
        why=(
            "The .NET single-file bundle format as dotnet/runtime writes it (HostModel's "
            "Bundler/Manifest/FileEntry/FileType and HostWriter, which holds the placeholder "
            "and signature) and as its host reads it (corehost bundle header/file_entry and "
            "apphost bundle_marker). ingest/dotnet_bundle.py follows these, dossier 0017. "
            "Pinned to v8.0.8, the runtime the fixtures were published against."
        ),
        files=tuple(
            (
                path.rsplit("/", 1)[-1],
                f"https://raw.githubusercontent.com/dotnet/runtime/v8.0.8/{path}",
            )
            for path in (
                "src/installer/managed/Microsoft.NET.HostModel/Bundle/Bundler.cs",
                "src/installer/managed/Microsoft.NET.HostModel/Bundle/Manifest.cs",
                "src/installer/managed/Microsoft.NET.HostModel/Bundle/FileEntry.cs",
                "src/installer/managed/Microsoft.NET.HostModel/Bundle/FileType.cs",
                "src/installer/managed/Microsoft.NET.HostModel/AppHost/HostWriter.cs",
                "src/native/corehost/bundle/header.h",
                "src/native/corehost/bundle/header.cpp",
                "src/native/corehost/bundle/file_entry.h",
                "src/native/corehost/bundle/file_entry.cpp",
                "src/native/corehost/apphost/bundle_marker.cpp",
                "LICENSE.TXT",
            )
        ),
    ),
    Source(
        name="dnfile-licence",
        license_note="MIT (MalwareFrank)",
        why=(
            "The licence of dnfile, the independent .NET metadata parser the test suite "
            "reads assemblies with to cross-check managed/dotnet_metadata.py (dossier 0017). "
            "A test dependency only; pinned to the release the cross-check was measured with."
        ),
        files=(
            ("LICENSE", "https://raw.githubusercontent.com/malwarefrank/dnfile/v0.18.0/LICENSE"),
        ),
    ),
    Source(
        name="goresym-licence",
        license_note="MIT (Mandiant)",
        why=(
            "The licence of GoReSym, the independent Go symbol recovery tool the Go "
            "cross-check script runs against the pclntab/buildinfo readers (dossier 0017). "
            "Run as a separate program, never linked or redistributed."
        ),
        files=(("LICENSE", "https://raw.githubusercontent.com/mandiant/GoReSym/v3.4.1/LICENSE"),),
    ),
    Source(
        name="nist-cavp-tdes-kat",
        license_note="US-government works, public domain (17 U.S.C. 105)",
        why=(
            "The NIST SP 800-17 known-answer tests in NIST's machine-readable form: the "
            "variable-plaintext, variable-key, permutation, inverse-permutation and "
            "substitution-table sets for ECB. Keyed with KEY1 = KEY2 = KEY3, TDEA is single "
            "DES, so these check the vendored DES tables entry by entry — the substitution "
            "set exists to reach every S-box entry. The scanned SP 800-17 PDF's OCR is not "
            "reliable enough to read vectors from."
        ),
        derived=tuple(
            DerivedFile(
                path=name,
                url=_CAVP_TDES_KAT,
                derive=_zip_member(f"KAT_TDES/{name}"),
                method=f"scripts/vendor_fetch.py:_zip_member (KAT_TDES/{name})",
            )
            for name in (
                "TECBvartext.rsp",
                "TECBvarkey.rsp",
                "TECBpermop.rsp",
                "TECBinvperm.rsp",
                "TECBsubtab.rsp",
            )
        ),
    ),
    Source(
        name="iana-tls-parameters",
        license_note=(
            "IANA registry data, public domain per RFC 8126 / IANA terms "
            "(https://www.iana.org/help/licensing-terms)"
        ),
        why=(
            "Tier 1 identity for the protocol layer: cipher-suite and supported-group "
            "code points with their registered names. M4 reports configured TLS and M6 "
            "reports negotiated TLS (`DynamicParameters.cipher_suite`/`tls_version`), and "
            "neither currently has an authority to normalise a suite name against."
        ),
        files=(
            (
                "tls-parameters-4.csv",
                "https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv",
            ),
            (
                "tls-parameters-8.csv",
                "https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv",
            ),
        ),
    ),
    Source(
        name="openssl-objects",
        license_note="Apache-2.0 (OpenSSL 3.x)",
        why=(
            "Tier 1 identity: the canonical OID <-> short/long name table, and the naming "
            "vocabulary a large share of scanned binaries were compiled against."
        ),
        files=(
            (
                "objects.txt",
                "https://raw.githubusercontent.com/openssl/openssl/master/crypto/objects/objects.txt",
            ),
        ),
    ),
    Source(
        name="openssl-symbols",
        license_note="Apache-2.0 (OpenSSL 3.x)",
        why=(
            "The M6 hook table's authority for OpenSSL: the canonical exported-symbol "
            "lists for libssl and libcrypto, with ordinals and per-symbol feature tags. "
            "A hook naming a symbol absent from these files fails generation, which is "
            "what keeps the hook table from silently falling behind an upstream rename "
            "(architecture doc: 'the hook table must be generated by the knowledge base')."
        ),
        files=(
            (
                "libssl.num",
                "https://raw.githubusercontent.com/openssl/openssl/master/util/libssl.num",
            ),
            (
                "libcrypto.num",
                "https://raw.githubusercontent.com/openssl/openssl/master/util/libcrypto.num",
            ),
            # Also taken at a release tag, because `master` renumbers every
            # entry's introducing version to the next major: all 5,717 rows in
            # the file above read `4_0_0`, which makes version deltas
            # unreadable. The tagged copy carries 9 distinct introduction tags
            # (3_0_0: 5427, 3_5_0: 190, 3_4_0: 186, 3_2_0: 103, 3_3_0: 12) and
            # is the one to diff against. Pinned rather than floating so a
            # re-fetch is reproducible.
            (
                "libcrypto-3.5.8.num",
                "https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.8/util/libcrypto.num",
            ),
            (
                "LICENSE.txt",
                "https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.8/LICENSE.txt",
            ),
        ),
    ),
    Source(
        name="sonar-cryptography",
        license_note="Apache-2.0 (PQCA/sonar-cryptography)",
        why=(
            "Tier 1 identity, the layer IANA does not publish: a decomposition of every "
            "TLS cipher suite into its constituent key-exchange, authentication, "
            "encryption and hash algorithms, plus OpenSSL and GnuTLS spellings of each "
            "suite. Our vendored IANA table carries 356 suites as names and code points "
            "only, so a suite recovered at runtime (M6's SSL_CIPHER_get_name) or from "
            "config (M4) can be reported but not decomposed. This turns one observed "
            "suite into four algorithm findings. LICENSE.txt is vendored alongside "
            "because the repository's licence is not at the conventional path."
        ),
        files=(
            (
                "ciphersuites.json",
                "https://raw.githubusercontent.com/PQCA/sonar-cryptography/main/mapper/ciphersuites.json",
            ),
            (
                "LICENSE.txt",
                "https://raw.githubusercontent.com/PQCA/sonar-cryptography/main/LICENSE.txt",
            ),
        ),
    ),
    Source(
        name="sonar-cryptography-go-rules",
        license_note="Apache-2.0 (PQCA/sonar-cryptography)",
        why=(
            "Call-site parameter rules for Go binaries (dossier 0019): which Go crypto "
            "function denotes which algorithm, and which argument carries its key size, "
            "salt, iteration count, cipher suites or TLS versions. The 22 Go detection-rule "
            "classes are vendored as written, at one pinned commit; "
            "scripts/generate_go_param_rules.py converts them to the scanner's rule format, "
            "keeping each rule's origin. They are written for Go source (SonarQube's AST), "
            "so only the knowledge is reused, not the engine."
        ),
        files=(
            *((f"{name}.java", _SONAR_GO_RULES_URL.format(name=name)) for name in _SONAR_GO_RULES),
            (
                "LICENSE.txt",
                f"https://raw.githubusercontent.com/PQCA/sonar-cryptography/{_SONAR_CRYPTO_COMMIT}/LICENSE.txt",
            ),
        ),
    ),
    Source(
        name="go-crypto-api",
        license_note="BSD-3-Clause (The Go Authors)",
        why=(
            "Ground truth for Go parameter rules (dossier 0019). api/go1*.txt is Go's own "
            "record of every public function, per release: a rule naming a function that "
            "is not there is a typo or a removed API, caught offline. The crypto and TLS "
            "sources give the numbers a binary carries -- crypto.Hash (5 = SHA-256), TLS "
            "CurveID (4588 = X25519MLKEM768), versions, cipher-suite IDs -- and each "
            "version's default TLS groups, so a config that sets none is still known. "
            "Pinned to release tags."
        ),
        files=(
            *(
                (
                    f"{tag}/{path.replace('/', '_')}",
                    f"https://raw.githubusercontent.com/golang/go/{tag}/src/{path}",
                )
                for tag in _GO_SOURCE_TAGS
                for path in _GO_SOURCE_FILES
            ),
            ("LICENSE", f"https://raw.githubusercontent.com/golang/go/{_GO_API_TAG}/LICENSE"),
        ),
        derived=tuple(
            DerivedFile(
                path=f"api/{release}.crypto.txt",
                url=f"https://raw.githubusercontent.com/golang/go/{_GO_API_TAG}/api/{release}.txt",
                derive=_lines_starting("pkg crypto"),
                method="scripts/vendor_fetch.py:_lines_starting('pkg crypto')",
            )
            for release in _GO_API_RELEASES
        ),
    ),
    Source(
        name="go-thirdparty-crypto",
        license_note="BSD-3-Clause (golang.org/x/crypto); MIT (golang-jwt/jwt, dgrijalva/jwt-go)",
        why=(
            "Ground truth for the Go parameter rules outside the standard library (dossier "
            "0019): x/crypto and the JWT libraries have no api/go1*.txt listing, so the files "
            "declaring each ruled function are vendored and params/go_source_api.py reads their "
            "signatures. A rule naming a missing function or a wrong argument position then "
            "fails the test suite instead of relying on a hand check. Laid out like Go's module "
            "cache (<module>@<version>/<path>); pinned to release tags."
        ),
        files=tuple(
            item
            for module, repo, tag, paths in _GO_THIRDPARTY
            for item in (
                *(
                    (
                        f"{module}@{tag}/{path}",
                        f"https://raw.githubusercontent.com/{repo}/{tag}/{path}",
                    )
                    for path in paths
                ),
                (
                    f"{module}@{tag}/LICENSE",
                    f"https://raw.githubusercontent.com/{repo}/{tag}/LICENSE",
                ),
            )
        ),
    ),
    Source(
        name="capa-rules",
        license_note="Apache-2.0 (mandiant/capa-rules)",
        why=(
            "Tier 4 fingerprints and Tier 3 constants, imported selectively. Surveyed "
            "before vendoring: of 51 rules in capa's crypto namespaces, 39 are written "
            "against instruction mnemonics, immediate values and basic-block structure "
            "— features that need the unbuilt N4 tier and have no consumer here. The "
            "17 rules carrying `api:` features (34 distinct Windows CryptoAPI and .NET "
            "names) and the 13 carrying `bytes:` tables are the importable part, and "
            "several of those tables are for algorithms with no profile here at all "
            "(Twofish Q0, Camellia SP, Skipjack FTable, Sosemanuk mul_a). Listed file "
            "by file rather than fetched as a tree, so what we vendor is reviewable in "
            "this diff."
        ),
        files=(
            ("LICENSE.txt", _CAPA_RAW + "LICENSE.txt"),
            *((f"{name}.yml", _CAPA_RAW + path) for name, path in _CAPA_IMPORTABLE_RULES),
        ),
    ),
    Source(
        name="windows-cng-api",
        license_note="MIT (microsoft/windows-rs)",
        why=(
            "The M6 hook table's authority for Windows CNG. Microsoft's own generated "
            "bindings declare each function with the DLL that exports it "
            '(`link!("bcrypt.dll" "system" fn BCryptEncrypt ...)`), which is stronger '
            "evidence than a header declaration, and carry the documented "
            "BCRYPT_*_ALGORITHM literal strings — the one platform where an algorithm "
            "arrives at a hook as a plain string rather than a handle or a numeric id. "
            "Pinned to a release tag rather than a branch: the path moved after 0.48.0, "
            "so the drift job will report this source as unchanged until it is re-pinned "
            "by hand."
        ),
        files=(
            (
                "LICENSE-MIT",
                "https://raw.githubusercontent.com/microsoft/windows-rs/0.48.0/license-mit",
            ),
            (
                "cryptography.rs",
                "https://raw.githubusercontent.com/microsoft/windows-rs/0.48.0/crates/libs/windows/src/Windows/Win32/Security/Cryptography/mod.rs",
            ),
        ),
    ),
    Source(
        name="apple-commoncrypto",
        license_note="APSL-2.0 (Apple Public Source License)",
        why=(
            "The M6 hook table's authority for macOS, and the only source that can make "
            "those hooks *useful*: CommonCrypto passes its algorithm as a bare integer "
            "(`CCCrypt(op, alg, ...)` where alg 0 = AES128, 1 = DES, ...), so without the "
            "enum published in these headers a hook fires and can name nothing. The "
            "generator reads both the function list and the CCAlgorithm / CCHmacAlgorithm "
            "/ CCPseudoRandomAlgorithm enumerations, the same pattern used for CNG's "
            "BCRYPT_*_ALGORITHM strings — the library's own published table, never a "
            "hand-typed mapping."
        ),
        files=(
            (
                "CommonCryptor.h",
                "https://raw.githubusercontent.com/Apple-FOSS-Mirror/CommonCrypto/master/CommonCrypto/CommonCryptor.h",
            ),
            (
                "CommonDigest.h",
                "https://raw.githubusercontent.com/Apple-FOSS-Mirror/CommonCrypto/master/CommonCrypto/CommonDigest.h",
            ),
            (
                "CommonHMAC.h",
                "https://raw.githubusercontent.com/Apple-FOSS-Mirror/CommonCrypto/master/CommonCrypto/CommonHMAC.h",
            ),
            (
                "CommonKeyDerivation.h",
                "https://raw.githubusercontent.com/Apple-FOSS-Mirror/CommonCrypto/master/CommonCrypto/CommonKeyDerivation.h",
            ),
        ),
    ),
    Source(
        name="conscrypt-jca-provider",
        license_note="Apache-2.0 (google/conscrypt)",
        why=(
            "The M6 hook table's authority for JVM and Android targets. Conscrypt's "
            "provider registers every JCA engine class it implements as "
            '`put("<Engine>.<Algorithm>", ...)`, so the file is simultaneously the '
            "engine list (the hook surface — each engine is a `getInstance(String)` "
            "factory whose argument is read as it arrives) and the algorithm vocabulary. "
            "Preferred over Oracle's *Standard Algorithm Names* document because it is "
            "Apache-2.0 and because it is the provider Android actually ships."
        ),
        files=(
            (
                "OpenSSLProvider.java",
                "https://raw.githubusercontent.com/google/conscrypt/master/common/src/main/java/org/conscrypt/OpenSSLProvider.java",
            ),
        ),
    ),
    Source(
        name="bouncycastle-provider",
        license_note="MIT (bcgit/bc-java LICENSE.html)",
        why=(
            "W1b vocabulary: every JCA service the BouncyCastle provider registers and every "
            "alias it maps onto one (RIJNDAEL -> AES, GOST3411 variants, DSTU7624, "
            "THREEFISH-512, the PQC families), dumped from the release jar's own provider "
            "map. The widest open-licence catalogue of algorithm names in practical use, "
            "with the alias -> algorithm pairing no name list carries."
        ),
        files=(
            ("LICENSE.html", "https://raw.githubusercontent.com/bcgit/bc-java/main/LICENSE.html"),
        ),
        derived=(
            DerivedFile(
                path="registrations.tsv",
                url="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.86/bcprov-jdk18on-1.86.jar",
                derive=_dump_jca_provider("org.bouncycastle.jce.provider.BouncyCastleProvider"),
                method="scripts/vendor_fetch.py:_dump_jca_provider (JDK, provider keySet)",
            ),
        ),
    ),
    Source(
        name="ietf-cipher-specs",
        license_note=(
            "IETF Trust (RFC 5794 onward and the draft: Trust Legal Provisions) or "
            "Internet Society (RFC 2268/3713/4269/4357: Full Copyright Statement permits "
            "unmodified copies) -- RFC text reproduced unmodified, read at generation "
            "time only"
        ),
        why=(
            "W5 normative sources for constant tables that cannot be derived "
            "arithmetically (RC2 PITABLE, SEED, ARIA, Camellia, GOST 28147-89 and "
            "Streebog/Kuznyechik S-boxes, SM3 IV). `scripts/generate_primitive_tables.py` "
            "parses the tables out of the specification text and refuses to emit one that "
            "disagrees with the same table lifted from a compiled build."
        ),
        files=(
            ("rfc2268.txt", "https://www.rfc-editor.org/rfc/rfc2268.txt"),
            ("rfc3713.txt", "https://www.rfc-editor.org/rfc/rfc3713.txt"),
            ("rfc4269.txt", "https://www.rfc-editor.org/rfc/rfc4269.txt"),
            ("rfc4357.txt", "https://www.rfc-editor.org/rfc/rfc4357.txt"),
            ("rfc5794.txt", "https://www.rfc-editor.org/rfc/rfc5794.txt"),
            ("rfc6986.txt", "https://www.rfc-editor.org/rfc/rfc6986.txt"),
            ("rfc7693.txt", "https://www.rfc-editor.org/rfc/rfc7693.txt"),
            ("rfc7801.txt", "https://www.rfc-editor.org/rfc/rfc7801.txt"),
            ("rfc8891.txt", "https://www.rfc-editor.org/rfc/rfc8891.txt"),
            (
                "draft-sca-cfrg-sm3-02.txt",
                "https://www.ietf.org/archive/id/draft-sca-cfrg-sm3-02.txt",
            ),
        ),
    ),
    Source(
        name="ietf-dh-groups",
        license_note=(
            "Internet Society (RFC 2409/3526: Full Copyright Statement permits unmodified "
            "copies) or IETF Trust (RFC 7919: Trust Legal Provisions) -- RFC text "
            "reproduced unmodified, read at generation time only"
        ),
        why=(
            "W5 finite-field Diffie-Hellman groups: the Oakley/MODP primes (RFC 2409 "
            "section 6, RFC 3526) and the negotiated FFDHE groups (RFC 7919 appendix A). "
            "`scripts/generate_group_constants.py` parses each prime out of the RFC text and "
            "refuses one that disagrees with the closed form the RFC states beside it."
        ),
        files=(
            ("rfc2409.txt", "https://www.rfc-editor.org/rfc/rfc2409.txt"),
            ("rfc3526.txt", "https://www.rfc-editor.org/rfc/rfc3526.txt"),
            ("rfc7919.txt", "https://www.rfc-editor.org/rfc/rfc7919.txt"),
        ),
    ),
    Source(
        name="twofish-reference",
        license_note=(
            "MIT (bcgit/bc-java LICENSE.html) and BSD-3-Clause (golang/crypto LICENSE) -- "
            "read at generation time and by the known-answer tests only"
        ),
        why=(
            "W5 Twofish tables. The Twofish paper is not an RFC and is not redistributable; "
            "Go's test suite carries the paper's 4-bit permutations t0..t3 (section 4.3.5), "
            "from which `scripts/generate_group_constants.py` derives q0/q1 and requires them to "
            "equal the tables in two independently written implementations (Go, Bouncy "
            "Castle). Both projects' test vectors are the behavioural KAT."
        ),
        files=(
            (
                "bc-LICENSE.html",
                "https://raw.githubusercontent.com/bcgit/bc-java/6d7d611b9dcb20c59b2172975ba2a863f17705dc/LICENSE.html",
            ),
            (
                "TwofishEngine.java",
                "https://raw.githubusercontent.com/bcgit/bc-java/6d7d611b9dcb20c59b2172975ba2a863f17705dc/core/src/main/java/org/bouncycastle/crypto/engines/TwofishEngine.java",
            ),
            (
                "TwofishTest.java",
                "https://raw.githubusercontent.com/bcgit/bc-java/6d7d611b9dcb20c59b2172975ba2a863f17705dc/core/src/test/java/org/bouncycastle/crypto/test/TwofishTest.java",
            ),
            (
                "go-LICENSE",
                "https://raw.githubusercontent.com/golang/crypto/b39ff6d641ecc5bb4b241737cb0c6b646f3e12a9/LICENSE",
            ),
            (
                "twofish.go",
                "https://raw.githubusercontent.com/golang/crypto/b39ff6d641ecc5bb4b241737cb0c6b646f3e12a9/twofish/twofish.go",
            ),
            (
                "twofish_test.go",
                "https://raw.githubusercontent.com/golang/crypto/b39ff6d641ecc5bb4b241737cb0c6b646f3e12a9/twofish/twofish_test.go",
            ),
        ),
    ),
    Source(
        name="openssl-ssl-headers",
        license_note="Apache-2.0 (OpenSSL 3.x)",
        why=(
            "W4: OpenSSL's own cipher-suite spellings. ssl3.h and tls1.h pair every suite's "
            "code point (SSL3_CK_*, TLS1_CK_*) with its OpenSSL name (*_TXT_*) and its IANA "
            "name (*_RFC_*), including the aliases (EDH-RSA-DES-CBC3-SHA for "
            "DHE-RSA-DES-CBC3-SHA). The sonar-cryptography table leaves openssl_name empty "
            "for 187 of 348 suites, among them RC4-MD5; `scripts/generate_ciphersuites.py` "
            "fills them from here, cross-checking each code point."
        ),
        files=(
            (
                "ssl3.h",
                "https://raw.githubusercontent.com/openssl/openssl/master/include/openssl/ssl3.h",
            ),
            (
                "tls1.h",
                "https://raw.githubusercontent.com/openssl/openssl/master/include/openssl/tls1.h",
            ),
            ("LICENSE.txt", "https://raw.githubusercontent.com/openssl/openssl/master/LICENSE.txt"),
        ),
    ),
    Source(
        name="mozilla-server-side-tls",
        license_note=(
            "MPL-2.0 (mozilla/ssl-config-generator LICENSE; file-level copyleft: vendored "
            "unmodified, never edited, nothing from it compiled into the product)"
        ),
        why=(
            "W4: the minimum Diffie-Hellman parameter size (`dh_param_size`), the TLS versions "
            "and the cipher/curve lists of Mozilla's server-side TLS configurations, read at "
            "generation time to set the weak-DH threshold and to cross-check protocol names."
        ),
        files=(
            (
                "6.0.json",
                "https://raw.githubusercontent.com/mozilla/ssl-config-generator/master/docs/guidelines/6.0.json",
            ),
            (
                "LICENSE",
                "https://raw.githubusercontent.com/mozilla/ssl-config-generator/master/LICENSE",
            ),
        ),
    ),
    Source(
        name="openssh-key-format",
        license_note="BSD-style (openssh-portable LICENCE)",
        why=(
            "W6/0014: OpenSSH's own description of its key formats. PROTOCOL.key defines the "
            "openssh-key-v1 private-key container (magic, cipher name, KDF name and options, "
            "public-key blobs); PROTOCOL.certkeys the certificate key types; sshkey.c the "
            "public-key blob layout and the key-type name table. Parsed by the scanner's "
            "tests as the authority for every format literal it matches."
        ),
        files=(
            (
                "PROTOCOL.key",
                "https://raw.githubusercontent.com/openssh/openssh-portable/V_9_9_P1/PROTOCOL.key",
            ),
            (
                "PROTOCOL.certkeys",
                "https://raw.githubusercontent.com/openssh/openssh-portable/V_9_9_P1/PROTOCOL.certkeys",
            ),
            (
                "sshkey.c",
                "https://raw.githubusercontent.com/openssh/openssh-portable/V_9_9_P1/sshkey.c",
            ),
            (
                "LICENCE",
                "https://raw.githubusercontent.com/openssh/openssh-portable/V_9_9_P1/LICENCE",
            ),
        ),
    ),
    Source(
        name="ssh-audit-kexdb",
        license_note="MIT (jtesta/ssh-audit LICENSE)",
        why=(
            "W4: ssh-audit's algorithm database: for each SSH key-exchange, host-key, cipher and "
            "MAC name, the failures and warnings it records (`FAIL_SHA1`, `FAIL_3DES`, "
            "`FAIL_1024BIT_MODULUS`...). Parsed as text, never executed. A name with a failure "
            "is flagged weak in an sshd_config."
        ),
        files=(
            (
                # Kept as .txt: it is data read as text, and a vendored .py would be
                # linted and type-checked as if it were this project's code.
                "ssh2_kexdb.py.txt",
                "https://raw.githubusercontent.com/jtesta/ssh-audit/master/src/ssh_audit/ssh2_kexdb.py",
            ),
            ("LICENSE", "https://raw.githubusercontent.com/jtesta/ssh-audit/master/LICENSE"),
        ),
    ),
    Source(
        name="iana-ssh-parameters",
        license_note=(
            "IANA registry data, public domain per RFC 8126 / IANA terms "
            "(https://www.iana.org/help/licensing-terms)"
        ),
        why=(
            "W4: the Secure Shell registries. Every algorithm name the SSH config parser "
            "classifies is checked against them (a typo in a table of names would otherwise "
            "pass silently), and the key-exchange registry's `OK to Implement` column "
            "(`SHOULD NOT` for diffie-hellman-group1-sha1, RFC 9142) is an authoritative "
            "weakness signal."
        ),
        files=(
            (
                "kex-names.csv",
                "https://www.iana.org/assignments/ssh-parameters/ssh-parameters-16.csv",
            ),
            (
                "encryption-names.csv",
                "https://www.iana.org/assignments/ssh-parameters/ssh-parameters-17.csv",
            ),
            (
                "mac-names.csv",
                "https://www.iana.org/assignments/ssh-parameters/ssh-parameters-18.csv",
            ),
            (
                "public-key-names.csv",
                "https://www.iana.org/assignments/ssh-parameters/ssh-parameters-19.csv",
            ),
        ),
    ),
    Source(
        name="liboqs",
        license_note="MIT (open-quantum-safe/liboqs LICENSE.txt)",
        why=(
            "W1b vocabulary: liboqs's canonical post-quantum algorithm identifiers "
            '(`#define OQS_KEM_alg_ml_kem_768 "ML-KEM-768"`, `OQS_SIG_alg_falcon_512`), '
            "covering families CycloneDX has no entry for (HQC, BIKE, Classic McEliece, "
            "FrodoKEM, NTRU Prime, MAYO, CROSS, UOV, SNOVA)."
        ),
        files=(
            (
                "kem.h",
                "https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/src/kem/kem.h",
            ),
            (
                "sig.h",
                "https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/src/sig/sig.h",
            ),
            (
                "LICENSE.txt",
                "https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/LICENSE.txt",
            ),
        ),
    ),
    Source(
        name="openssl-api-headers",
        license_note=(
            "OpenSSL 1.1.1w: OpenSSL + SSLeay dual licence (LICENSE); OpenSSL 3.5.0: Apache-2.0"
        ),
        why=(
            "Dossier 0020: the numbers behind OpenSSL's names, per release -- NIDs (obj_mac.h), "
            "EVP_PKEY ids, ctrl codes, RSA padding and TLS version numbers -- and which APIs "
            "are macros (over EVP_PKEY_CTX_ctrl / SSL_CTX_ctrl) in which release. Read by "
            "scripts/generate_c_param_rules.py; the scanner never parses headers."
        ),
        files=(
            *_openssl_header_files(),
            (
                "1.1.1w/LICENSE",
                "https://raw.githubusercontent.com/openssl/openssl/OpenSSL_1_1_1w/LICENSE",
            ),
            (
                "3.5.0/LICENSE.txt",
                "https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.0/LICENSE.txt",
            ),
        ),
    ),
    Source(
        name="cpython-bytecode-tables",
        license_note="PSF-2.0 (LICENSE at the pinned main commit)",
        why=(
            "Dossier 0024: every CPython 3.x line's opcode numbers, argument kinds, inline cache "
            "sizes and the full pyc magic-number history, for the scanner's own bytecode reader. "
            "Read by scripts/generate_python_tables.py; the scanner never parses these files."
        ),
        files=_cpython_table_files(),
    ),
    Source(
        name="mingw-w64-crypto-headers",
        license_note="public domain (each header: 'placed in the Public Domain'; DISCLAIMER.PD)",
        why=(
            "Dossier 0021: the numbers and strings behind the Windows crypto API -- CALG_* "
            "(composed of ALG_CLASS/TYPE/SID), BCRYPT_*_ALGORITHM and chaining-mode strings, "
            "NCRYPT property names, SP_PROT_* protocol bits, SCHANNEL_CRED's fields -- and the "
            "functions' C signatures. Read by scripts/generate_win_param_rules.py."
        ),
        files=(
            *(
                (
                    name,
                    f"https://raw.githubusercontent.com/mingw-w64/mingw-w64/{_MINGW_TAG}/"
                    f"mingw-w64-headers/include/{name}",
                )
                for name in _MINGW_HEADERS
            ),
            (
                "DISCLAIMER.PD",
                f"https://raw.githubusercontent.com/mingw-w64/mingw-w64/{_MINGW_TAG}/DISCLAIMER.PD",
            ),
        ),
    ),
    Source(
        name="mbedtls-api-headers",
        license_note=(
            "Apache-2.0 OR GPL-2.0-or-later (mbedTLS and TF-PSA-Crypto LICENSE, every file's "
            "SPDX line); taken under Apache-2.0"
        ),
        why=(
            "Dossier 0022: the numbers behind mbedTLS's and PSA Crypto's names per release line "
            "-- enum values, PSA algorithm and key-type encodings, argument positions, inline "
            "setters and struct layouts -- and each line's shared-library sonames. Read by "
            "scripts/generate_c_param_rules_mbedtls.py; the scanner never parses headers."
        ),
        files=_mbedtls_header_files(),
    ),
    Source(
        name="liboqs-api-headers",
        license_note="MIT (liboqs LICENSE.txt, at each tag)",
        why=(
            "Dossier 0025: liboqs's algorithm identifiers per release -- the OQS_KEM_alg_* / "
            "OQS_SIG_alg_* / OQS_SIG_STFL_alg_* strings, the per-algorithm exports, each "
            "family's documented parameter sets and edition (docs/algorithms/*.yml), and the "
            "soname. Read by scripts/generate_c_param_rules_liboqs.py; never at scan time."
        ),
        files=_liboqs_files(),
    ),
    Source(
        name="libsodium-api-headers",
        license_note="ISC (libsodium LICENSE, at each tag)",
        why=(
            "Dossier 0026: libsodium's exports, size and cost macros (*_KEYBYTES, *_OPSLIMIT_*, "
            "*_MEMLIMIT_*, *_ALG_*, *_PRIMITIVE) per release, the libtool version that fixes the "
            "soname, and the pwhash sources behind crypto_pwhash_str's default and scrypt's "
            "parameter choice. Read by scripts/generate_c_param_rules_sodium.py; never at scan "
            "time."
        ),
        files=_libsodium_files(),
        derived=_libsodium_derived(),
    ),
    Source(
        name="argon2-api-headers",
        license_note="CC0-1.0 OR Apache-2.0 (phc-winner-argon2 LICENSE); taken under Apache-2.0",
        why=(
            "Dossier 0026: libargon2's prototypes, argon2_type / argon2_version values, "
            "argon2_context's layout and the soname (Makefile ABI_VERSION). Read by "
            "scripts/generate_c_param_rules_sodium.py; never at scan time."
        ),
        files=_argon2_files(),
    ),
    Source(
        name="s2n-tls-policies",
        license_note="Apache-2.0 (s2n-tls LICENSE, at each tag)",
        why=(
            "Dossier 0029: s2n-tls's security policies -- each policy name's minimum TLS version, "
            "cipher suites (IANA names), curves and post-quantum groups -- at the last patch of "
            "each minor line, and every tag's policy-name table (the aliases' history). Read by "
            "scripts/generate_c_param_rules_s2n.py; never at scan time."
        ),
        files=_s2n_files(),
        derived=_s2n_aliases(),
    ),
    Source(
        name="nss-api-headers",
        license_note="MPL-2.0 (NSS COPYING, at each tag; files kept with their notices)",
        why=(
            "Dossier 0030: the numbers NSS's APIs take -- CKM_* mechanisms, SECOidTag, "
            "HASH_HashType, TLS suite ids, SSL versions and options -- and the prototypes they "
            "go to, at five releases. Read by scripts/generate_c_param_rules_nss.py; never at "
            "scan time."
        ),
        files=_nss_files(),
    ),
    Source(
        name="botan-api-headers",
        license_note="BSD-2-Clause (Botan license.txt, at each tag)",
        why=(
            "Dossier 0031: the declarations of Botan 3's factories, key constructors and "
            "public-key operation classes -- which parameter is the algorithm name, the key "
            "size, the padding -- at five releases. Read by "
            "scripts/generate_cpp_param_rules_botan.py; never at scan time."
        ),
        files=_botan_files(),
        derived=_botan_derived(),
    ),
    Source(
        name="spring-security-crypto-sources",
        license_note="Apache-2.0 (spring-security LICENSE.txt at each release tag)",
        why=(
            "Dossier 0033: the password encoders' and encryptors' declarations and code -- which "
            "parameter is the cost, the memory (and in what unit), the salt / hash length, the "
            "PBKDF2 hash -- at three releases. Read by scripts/generate_jvm_param_rules_libs.py; "
            "never at scan time."
        ),
        files=_jvm_library_licences("spring-security-crypto"),
        derived=_jvm_library_derived("spring-security-crypto"),
    ),
    Source(
        name="jasypt-sources",
        license_note="Apache-2.0 (jasypt sources jar META-INF/LICENSE.txt, at each release)",
        why=(
            "Dossier 0033: the PBE encryptors' and digesters' setters, the fields they set, the "
            "fields' defaults and where the code uses them (Cipher / SecretKeyFactory / "
            "MessageDigest, PBEParameterSpec), and the util classes that configure them -- at "
            "three releases. Read by scripts/generate_jvm_param_rules_libs.py; never at scan time."
        ),
        derived=_jvm_library_derived("jasypt"),
    ),
    Source(
        name="commons-crypto-sources",
        license_note="Apache-2.0 (commons-crypto LICENSE.txt at each release tag)",
        why=(
            "Dossier 0033: the cipher factories' declarations and Javadoc -- the `transformation` "
            "argument (algorithm/mode/padding) -- at two releases. Read by "
            "scripts/generate_jvm_param_rules_libs.py; never at scan time."
        ),
        files=_jvm_library_licences("commons-crypto"),
        derived=_jvm_library_derived("commons-crypto"),
    ),
    Source(
        name="nimbus-jose-jwt-sources",
        license_note="Apache-2.0 (nimbus-jose-jwt LICENSE.txt at each release tag)",
        why=(
            "Dossier 0033: the JWS / JWE header constructors' `alg` parameter and the "
            "JWSAlgorithm / JWEAlgorithm constants' names, at two releases. Read by "
            "scripts/generate_jvm_param_rules_libs.py; never at scan time."
        ),
        files=_jvm_library_licences("nimbus-jose-jwt"),
        derived=_jvm_library_derived("nimbus-jose-jwt"),
    ),
    Source(
        name="jose4j-sources",
        license_note="Apache-2.0 (jose4j LICENSE at each release tag)",
        why=(
            "Dossier 0033: the `alg` / `enc` header setters and the classes that inherit them, "
            "at two releases. Read by scripts/generate_jvm_param_rules_libs.py; never at scan "
            "time."
        ),
        files=_jvm_library_licences("jose4j"),
        derived=_jvm_library_derived("jose4j"),
    ),
    Source(
        name="tink-sources",
        license_note="Apache-2.0 (tink-java LICENSE at each release tag)",
        why=(
            "Dossier 0033: Tink's named key templates (each key manager's namedParameters), the "
            "Predefined*Parameters constants and their builders' values, and the primitives "
            "that show each parameters class's algorithm -- at two releases. Read by "
            "scripts/generate_jvm_param_rules_libs.py; never at scan time."
        ),
        files=_jvm_library_licences("tink"),
        derived=_jvm_library_derived("tink"),
    ),
    Source(
        name="ruby-api-sources",
        license_note="BSD-2-Clause (ruby/rbs and ruby/openssl BSDL, at each tag)",
        why=(
            "Dossier 0034: Ruby's openssl / digest API as ruby/rbs declares it (positional and "
            "keyword parameters, RDoc) and ruby/openssl's C sources for its constants and "
            "setters. Read by scripts/generate_ruby_param_rules.py; never at scan time."
        ),
        files=_ruby_files(),
    ),
    Source(
        name="php-api-sources",
        license_note=(
            "php-src stubs and ext/sodium: PHP License 3.01 (LICENSE.txt per tag); the manual "
            "pages: CC BY 3.0, the PHP Documentation Group (manual/LICENSE.txt)"
        ),
        why=(
            "Dossier 0034: PHP's crypto functions as each release declares them (positions, "
            "defaults, constants) and as the manual explains them. Read by "
            "scripts/generate_php_param_rules.py; never at scan time."
        ),
        files=_php_files(),
    ),
    Source(
        name="node-api-docs",
        license_note="MIT (Node.js LICENSE at each release tag)",
        why=(
            "Dossier 0034: Node's crypto and tls documentation -- what each parameter means "
            "where the declarations' JSDoc does not say (generateKey's `length` is in bits). "
            "Read by scripts/generate_js_param_rules.py; never at scan time."
        ),
        files=_node_docs_files(),
    ),
    Source(
        name="types-node",
        license_note="MIT (DefinitelyTyped @types/node LICENSE, in each package)",
        why=(
            "Dossier 0034: Node's crypto and tls API as declared -- each overload's parameter "
            "names, the options interfaces and the JSDoc that says what each means. Read by "
            "scripts/generate_js_param_rules.py; never at scan time."
        ),
        derived=_types_node_derived(),
    ),
    Source(
        name="js-library-types",
        license_note=(
            "MIT (DefinitelyTyped, jose, argon2) / BSD-3-Clause (bcryptjs); in each package"
        ),
        why=(
            "Dossier 0034: the JavaScript crypto libraries' APIs as declared -- jsonwebtoken, "
            "jose, crypto-js, node-forge, bcrypt / bcryptjs, argon2: parameter names, option "
            "interfaces and the JSDoc that says what each means. Read by "
            "scripts/generate_js_library_rules.py; never at scan time."
        ),
        derived=_js_library_types_derived(),
    ),
    Source(
        name="php-library-sources",
        license_note="MIT (phpseclib LICENSE) / BSD-3-Clause (firebase/php-jwt LICENSE)",
        why=(
            "Dossier 0034: phpseclib 3 and firebase/php-jwt as written -- each method's "
            "parameters and defaults, the class constants and the docblocks that say what each "
            "means. Read by scripts/generate_php_library_rules.py; never at scan time."
        ),
        files=_php_library_files(),
    ),
    Source(
        name="ruby-library-sources",
        license_note="MIT (ruby-jwt LICENSE, bcrypt-ruby COPYING, rbnacl LICENSE.txt)",
        why=(
            "Dossier 0034: ruby-jwt, bcrypt-ruby and rbnacl as written -- each method's "
            "parameters and defaults and the YARD comments that say what each means. Read by "
            "scripts/generate_ruby_library_rules.py; never at scan time."
        ),
        files=_ruby_library_files(),
    ),
    Source(
        name="nsec-sources",
        license_note="MIT (NSec LICENSE at each release tag)",
        why=(
            "Dossier 0033: the algorithm properties (AeadAlgorithm.Aes256Gcm, ...), the classes "
            "they return, the libsodium functions those call and the sizes their constructors "
            "are given. Read by scripts/generate_dotnet_param_rules_libs.py; never at scan time."
        ),
        files=_dotnet_library("nsec")[0],
        derived=_dotnet_library("nsec")[1],
    ),
    Source(
        name="libsodium-core-sources",
        license_note="MIT (libsodium-core LICENSE at each release tag)",
        why=(
            "Dossier 0033: each public method's libsodium calls, PasswordHash's strength enums "
            "and the limits each maps to. Read by scripts/generate_dotnet_param_rules_libs.py; "
            "never at scan time."
        ),
        files=_dotnet_library("libsodium-core")[0],
        derived=_dotnet_library("libsodium-core")[1],
    ),
    Source(
        name="identitymodel-sources",
        license_note="MIT (identitymodel-extensions-for-dotnet LICENSE.txt at each release tag)",
        why=(
            "Dossier 0033: the SigningCredentials / EncryptingCredentials constructors' "
            "algorithm parameters. Read by scripts/generate_dotnet_param_rules_libs.py; never at "
            "scan time."
        ),
        files=_dotnet_library("identitymodel")[0],
        derived=_dotnet_library("identitymodel")[1],
    ),
    Source(
        name="sonar-cryptography-java-rules",
        license_note="Apache-2.0 (cbomkit/sonar-cryptography LICENSE.txt)",
        why=(
            "Dossier 0023: PQCA / cbomkit's Java detection rules -- JCA, BouncyCastle "
            "lightweight API, SSL, SecureRandom: which call carries which algorithm, key / MAC / "
            "block / salt / IV size or protocol in which argument. The DSL the Go rules (0019) "
            "were generated from; read by scripts/generate_jvm_param_rules.py."
        ),
        files=(
            (
                "LICENSE.txt",
                f"https://raw.githubusercontent.com/cbomkit/sonar-cryptography/{_SONAR_JAVA_COMMIT}/LICENSE.txt",
            ),
        ),
        derived=(
            DerivedFile(
                path="java-detection-rules.txt",
                url=f"https://codeload.github.com/cbomkit/sonar-cryptography/zip/{_SONAR_JAVA_COMMIT}",
                derive=_zip_tree("java/src/main/java/com/ibm/plugin/rules/detection/", ".java"),
                method="vendor_fetch._zip_tree(java/.../rules/detection/, .java)",
            ),
        ),
    ),
    Source(
        name="sonar-cryptography-python-rules",
        license_note="Apache-2.0 (cbomkit/sonar-cryptography LICENSE.txt)",
        why=(
            "Dossier 0024: PQCA / cbomkit's Python detection rules -- pyca/cryptography's "
            "ciphers, hashes, KDFs, MACs, key generation, padding and key wrapping: which call "
            "carries which algorithm or size in which argument. Read by "
            "scripts/generate_python_param_rules.py."
        ),
        files=(
            (
                "LICENSE.txt",
                f"https://raw.githubusercontent.com/cbomkit/sonar-cryptography/{_SONAR_JAVA_COMMIT}/LICENSE.txt",
            ),
        ),
        derived=(
            DerivedFile(
                path="python-detection-rules.txt",
                url=f"https://codeload.github.com/cbomkit/sonar-cryptography/zip/{_SONAR_JAVA_COMMIT}",
                derive=_zip_tree("python/src/main/java/com/ibm/plugin/rules/detection/", ".java"),
                method="vendor_fetch._zip_tree(python/.../rules/detection/, .java)",
            ),
        ),
    ),
    Source(
        name="qs-knowledge-base-python",
        license_note=(
            "QClairVoyance internal (QuantShield-Code-Scanner, the company's own work); rows "
            "describe Apache-2.0 / BSD / MIT / PSF-2.0 libraries (dossier 0024, section 1); "
            "paramiko and jwcrypto (LGPL) left out"
        ),
        why=(
            "Dossier 0024: the knowledge base's Python decision points (signatures with "
            "parameter names, algorithm hints) and its dotted-constant table -- the rules' "
            "source, the API coverage denominator and the py_symbol decoder's names."
        ),
        files=(
            *(
                (
                    f"Python/{lib}_crypto_api_spec.csv",
                    _qs_kb_url(f"Python/crypto_api_spec/{lib}_crypto_api_spec.csv"),
                )
                for lib in _KB_PYTHON_LIBRARIES
            ),
            (
                "Python/python_constants.csv",
                _qs_kb_url("Python/crypto_api_spec/python_constants.csv"),
            ),
        ),
    ),
    Source(
        name="qs-knowledge-base-go",
        license_note=(
            "QClairVoyance internal (QuantShield-Code-Scanner, the company's own work); rows "
            "describe BSD-3-Clause (Go standard library, golang.org/x/crypto) and MIT "
            "(golang-jwt) libraries"
        ),
        why=(
            "Dossier 0019: the knowledge base's Go decision points (standard library, x/crypto, "
            "golang-jwt) -- the denominator of scripts/param_api_coverage.py's Go coverage."
        ),
        files=tuple(
            (
                f"Go/{lib}_crypto_api_spec.csv",
                _qs_kb_url(f"Go/crypto_api_spec/{lib}_crypto_api_spec.csv"),
            )
            for lib in ("go_std", "go_x_crypto", "golang-jwt")
        ),
    ),
    Source(
        name="crysl-rules",
        license_note=(
            "EPL-2.0 (each rule set's LICENSE and pom.xml); vendored unmodified, read only by the "
            "generator -- dossier 0023"
        ),
        why=(
            "Dossier 0023: CrySL specifications (CogniCrypt) for the JCA, BouncyCastle (JCA "
            "provider and lightweight API) and Tink: every API a class offers (EVENTS) and the "
            "values each argument may take (CONSTRAINTS, e.g. keySize in {2048, 3072, 4096})."
        ),
        files=tuple(
            (
                f"{rule_set}/LICENSE",
                f"https://raw.githubusercontent.com/CROSSINGTUD/Crypto-API-Rules/{_CRYSL_COMMIT}/{rule_set}/LICENSE",
            )
            for rule_set in _CRYSL_RULE_SETS
        ),
        derived=tuple(
            DerivedFile(
                path=f"{rule_set}/rules.crysl.txt",
                url=f"https://codeload.github.com/CROSSINGTUD/Crypto-API-Rules/zip/{_CRYSL_COMMIT}",
                derive=_zip_tree(f"{rule_set}/", ".crysl"),
                method=f"vendor_fetch._zip_tree({rule_set}/, .crysl)",
            )
            for rule_set in _CRYSL_RULE_SETS
        ),
    ),
    Source(
        name="codeql-jca-model",
        license_note="MIT (github/codeql LICENSE)",
        why=(
            "Dossier 0023: CodeQL's experimental quantum JCA model -- the JCA classes and methods "
            "a CBOM inventory reads. A cross-check of the JVM rules' API list, not a rule source."
        ),
        files=(
            (
                "JCA.qll",
                f"https://raw.githubusercontent.com/github/codeql/{_CODEQL_COMMIT}/java/ql/lib/experimental/quantum/JCA.qll",
            ),
            (
                "LICENSE",
                f"https://raw.githubusercontent.com/github/codeql/{_CODEQL_COMMIT}/LICENSE",
            ),
        ),
    ),
    Source(
        name="qs-knowledge-base-managed",
        license_note=(
            "QClairVoyance internal (QuantShield-Code-Scanner, the company's own work); rows "
            "describe MIT / Apache-2.0 libraries, and OpenJDK's API (GPL-2.0 with the Classpath "
            "Exception: names and signatures only) -- see dossier 0023"
        ),
        why=(
            "Dossier 0023: the knowledge base's Java and .NET decision points (calls that choose "
            "an algorithm or parameter) for the libraries the managed rules cover -- the API "
            "coverage denominator and the API list where no rule source exists."
        ),
        derived=(
            DerivedFile(
                path="Java/java_calls.csv",
                url=_qs_kb_url("Java/crypto_api_spec/java_crypto_api_spec.csv"),
                derive=_csv_rows(_kb_java_row),
                method="vendor_fetch._csv_rows(_kb_java_row)",
            ),
        ),
        files=tuple(
            (f"CSharp/{name}", _qs_kb_url(f"CSharp/crypto_api_spec/{name}"))
            for name in (
                "dotnet_crypto_api_spec.csv",
                "bouncycastle_net_crypto_api_spec.csv",
                "nsec_crypto_api_spec.csv",
                "dotnet_jwt_crypto_api_spec.csv",
            )
        ),
    ),
    Source(
        name="qs-knowledge-base",
        license_note=(
            "QClairVoyance internal (QuantShield-Code-Scanner, the company's own work); the "
            "OpenSSL rows describe the Apache-2.0 OpenSSL API, the Windows rows mingw-w64's "
            "public-domain headers, the mbedTLS rows the Apache-2.0 option of mbedTLS's dual "
            "licence -- see dossiers 0020, 0021, 0022"
        ),
        why=(
            "Dossier 0020: the source-scanner knowledge base at commit "
            f"{_QS_KB_COMMIT[:12]} -- which C APIs choose an algorithm or parameter "
            "(role decision_point), argument positions of IVs, salts and KDF costs checked "
            "against real headers, TLS group aliases. The denominator of the API-coverage "
            "measure and an input to scripts/generate_c_param_rules.py."
        ),
        files=tuple((path, _qs_kb_url(path)) for path in _QS_KB_FILES),
    ),
)


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    """An https URL, or `git:<repository>@<commit>:<path>`: one file of a local clone at a
    pinned commit (for sources that are not public)."""
    if url.startswith("git:"):
        repository, _, rest = url[4:].rpartition("@")
        commit, _, path = rest.partition(":")
        shown: bytes = subprocess.run(  # noqa: S603 — fixed argv, vendor-time developer tool
            ["git", "-C", repository, "show", f"{commit}:{path}"],  # noqa: S607
            capture_output=True,
            check=True,
        ).stdout
        return shown.replace(b"\r\n", b"\n")
    if url in _FETCHED:  # one source archive feeds several derived files
        return _FETCHED[url]
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    for attempt in range(4):  # large archives over a slow link: retry a timed-out read
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
                payload: bytes = response.read()
            break
        except TimeoutError:
            if attempt == 3:
                raise
    if url.endswith(".zip"):
        _FETCHED.clear()  # keep only the latest archive in memory
        _FETCHED[url] = payload
    return payload


_FETCHED: dict[str, bytes] = {}


def snapshot_dir(source: Source, date: str) -> Path:
    return VENDOR_ROOT / source.name / date


def latest_snapshot(source: Source) -> Path | None:
    root = VENDOR_ROOT / source.name
    if not root.is_dir():
        return None
    dated = sorted(p for p in root.iterdir() if p.is_dir())
    return dated[-1] if dated else None


def write_manifest(
    target: Path,
    source: Source,
    date: str,
    digests: dict[str, str],
    input_digests: dict[str, str] | None = None,
) -> None:
    lines = [
        "# Generated by scripts/vendor_fetch.py — do not edit by hand.",
        "#",
        f"# {source.why}",
        "",
        f'source = "{source.name}"',
        f'fetched = "{date}"',
        f'license = "{source.license_note}"',
        "",
    ]
    for relative, url in source.files:
        lines.extend(
            [
                "[[file]]",
                f'path = "{relative}"',
                f'url = "{url}"',
                f'sha256 = "{digests[relative]}"',
                "",
            ]
        )
    for derived in source.derived:
        lines.extend(
            [
                "[[file]]",
                f'path = "{derived.path}"',
                f'url = "{derived.url}"',
                f'sha256 = "{digests[derived.path]}"',
                f'input_sha256 = "{(input_digests or {})[derived.path]}"',
                f'derivation = "{derived.method}"',
                "",
            ]
        )
    (target / "MANIFEST.toml").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def fetch_source(source: Source, date: str, *, check_only: bool) -> int:
    """Number of files that differ from the newest snapshot (0 = no upstream change).

    With `--check` nothing is written (used by the drift job)."""
    previous = latest_snapshot(source)
    target = snapshot_dir(source, date)
    digests: dict[str, str] = {}
    changed = 0

    input_digests: dict[str, str] = {}
    pending: list[tuple[str, bytes]] = [(relative, fetch(url)) for relative, url in source.files]
    for derived in source.derived:
        upstream = fetch(derived.url)
        input_digests[derived.path] = sha256_of(upstream)
        pending.append((derived.path, derived.derive(upstream)))

    for relative, payload in pending:
        digest = sha256_of(payload)
        digests[relative] = digest

        prior_path = None if previous is None else previous / relative
        prior_digest = (
            sha256_of(prior_path.read_bytes())
            if prior_path is not None and prior_path.is_file()
            else None
        )
        status = (
            "new" if prior_digest is None else ("changed" if prior_digest != digest else "same")
        )
        if status != "same":
            changed += 1
        print(f"  {status:<8} {source.name}/{relative}  ({len(payload)} bytes, {digest[:12]})")

        if not check_only:
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)

    if not check_only:
        write_manifest(target, source, date, digests, input_digests)
    return changed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="*", help="source names; default is all")
    parser.add_argument(
        "--check",
        action="store_true",
        help="re-fetch and report differences without writing a new snapshot",
    )
    parser.add_argument(
        "--date",
        default=datetime.now(UTC).strftime("%Y-%m-%d"),
        help="snapshot date directory (default: today, UTC)",
    )
    args = parser.parse_args(argv)

    selected = [s for s in SOURCES if not args.sources or s.name in args.sources]
    if not selected:
        print(f"no such source; known: {', '.join(s.name for s in SOURCES)}", file=sys.stderr)
        return 2

    total_changed = 0
    for source in selected:
        print(f"{source.name} ({source.license_note})")
        total_changed += fetch_source(source, args.date, check_only=args.check)

    if args.check:
        print(f"\n{total_changed} file(s) differ from the newest vendored snapshot")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
