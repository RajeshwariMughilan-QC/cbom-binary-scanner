"""Fetches upstream knowledge-base snapshots into `vendor/<source>/<date>/`.

Run by hand, never by the package and never by the test suite — see
`docs/plans/x1-knowledge-base-expansion.md` §"Invariants". The scanner reads
vendored bytes only; nothing in `src/` may reach the network, at import time
or at any other time.

Each snapshot directory gets a `MANIFEST.toml` recording, per file, the exact
URL it came from, the fetch date, its SHA-256, and the upstream licence. Two
things depend on that manifest: `tests/test_vendor_snapshots.py`, which
verifies the bytes still hash to what the manifest claims (offline), and the
`snapshot-drift` CI job, which re-fetches and reports when upstream has moved.

Usage:
    python scripts/vendor_fetch.py                 # fetch every source
    python scripts/vendor_fetch.py std-curves      # one source
    python scripts/vendor_fetch.py --check         # re-fetch, diff, do not write
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
import urllib.request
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
    """One upstream knowledge-base source.

    `license_note` is recorded per source because the licence governs what we
    may do with the *content*, not just the file: the plan's exclusion list
    (GPLv2 rule sets) is enforced by nobody adding them here, so every entry
    states its licence where a reviewer will see it.
    """

    name: str
    license_note: str
    why: str
    files: tuple[tuple[str, str], ...] = field(default_factory=tuple)  # (relative path, URL)
    derived: tuple[DerivedFile, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DerivedFile:
    """A snapshot file computed from a pinned upstream input rather than copied.

    For inputs too large or too opaque to vendor as-is (a provider jar), the
    snapshot holds a reviewable text derivation and the manifest pins the
    input's own SHA-256 next to the output's, so the derivation is
    reproducible and the upstream bytes are still identified exactly.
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


SOURCES: tuple[Source, ...] = (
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
        name="ietf-cipher-specs",
        license_note=(
            "RFC 2268/3713/4269/4357: Internet Society Full Copyright Statement (derivative "
            "works permitted without restriction if the notice is kept, document unmodified); "
            "RFC 5794/5831/6986/7693/7801/7836/8891 and draft-sca-cfrg-sm3-02: IETF Trust, BCP 78 "
            "(code components under the Revised BSD licence per Trust Legal Provisions 4.e). "
            "Each file is vendored unmodified with its own notice."
        ),
        why=(
            "W5 Tier 3 constants for stripped-binary detection: the normative published "
            "tables (RC2 PITABLE, Camellia/SEED/ARIA S-boxes, GOST 28147-89 S-box parameter "
            "sets, Streebog and Kuznyechik pi/tau/A/C, BLAKE2 sigma, SM3 constants) are parsed "
            "from the specification text by scripts/generate_constant_tables.py instead of "
            "being typed, and each is proven by a full-algorithm known-answer test."
        ),
        files=(
            (
                "rfc2268.txt",
                "https://www.rfc-editor.org/rfc/rfc2268.txt",
            ),
            (
                "rfc3713.txt",
                "https://www.rfc-editor.org/rfc/rfc3713.txt",
            ),
            (
                "rfc4269.txt",
                "https://www.rfc-editor.org/rfc/rfc4269.txt",
            ),
            (
                "rfc4357.txt",
                "https://www.rfc-editor.org/rfc/rfc4357.txt",
            ),
            (
                "rfc5794.txt",
                "https://www.rfc-editor.org/rfc/rfc5794.txt",
            ),
            (
                "rfc5831.txt",
                "https://www.rfc-editor.org/rfc/rfc5831.txt",
            ),
            (
                "rfc6986.txt",
                "https://www.rfc-editor.org/rfc/rfc6986.txt",
            ),
            (
                "rfc7693.txt",
                "https://www.rfc-editor.org/rfc/rfc7693.txt",
            ),
            (
                "rfc7801.txt",
                "https://www.rfc-editor.org/rfc/rfc7801.txt",
            ),
            (
                "rfc7836.txt",
                "https://www.rfc-editor.org/rfc/rfc7836.txt",
            ),
            (
                "rfc8891.txt",
                "https://www.rfc-editor.org/rfc/rfc8891.txt",
            ),
            (
                "draft-sca-cfrg-sm3-02.txt",
                "https://www.ietf.org/archive/id/draft-sca-cfrg-sm3-02.txt",
            ),
        ),
    ),
)


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        payload: bytes = response.read()
    return payload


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
    """Returns the number of files whose bytes differ from the newest existing
    snapshot — 0 meaning upstream has not moved. `--check` reports that count
    without writing, which is what the drift job runs."""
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
