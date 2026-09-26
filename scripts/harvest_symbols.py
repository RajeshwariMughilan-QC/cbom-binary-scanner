"""Harvests crypto symbols from the corpus and labels them by source agreement.

Phase C of `docs/plans/x1-knowledge-base-expansion.md`, scoped by
`docs/plans/phase-c-d-research-dossier.md`.

**The problem this addresses.** `x1/profiles.py` carries ~2 symbols per
profile, overwhelmingly OpenSSL and PQClean spellings, because they were
hand-written. The corpus has always held the ground truth — every library
built at four optimisation levels by two compilers — and nothing could read
it, since `native/elf.py` parses `.dynsym` and a static archive's members
have `.symtab`. `native/ar_archive.py` closes that.

**Three sources, per the plan's Tier 4 policy**, and every emitted symbol
carries which of them agreed:

- `confirmed` — in an upstream export manifest **and** observed in a built
  artifact. The strongest claim available.
- `documented_not_observed` — in the manifest only. Real, and useful against
  an unstripped dynamic target, but invisible in the builds we analyse.
- `observed_undocumented` — in the corpus only. Often the *better*
  fingerprint, being internal and therefore version-specific, and the
  category a manifest-only harvest would never produce.

Only OpenSSL publishes a manifest among the corpus libraries, so only
OpenSSL symbols can carry the first two labels. That asymmetry is reported
rather than smoothed over: mbedTLS, wolfSSL, libsodium and BoringSSL
symbols are `observed_undocumented` by construction, not by discovery, and
reading them as "undocumented" in the pejorative sense would be wrong.

**This script proposes; it does not write.** Attribution of a symbol to an
algorithm is a per-library naming heuristic, and the plan is explicit that a
wrong rule must be traceable rather than mysterious. Output is a report a
person reads before adding anything to a profile.

    python scripts/harvest_symbols.py                 # summary
    python scripts/harvest_symbols.py --profile aes   # candidates for one profile
    python scripts/harvest_symbols.py --unattributed  # crypto symbols no profile claims
"""

from __future__ import annotations

import argparse
import itertools
import re
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.native.ar_archive import read_symbols  # noqa: E402
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES  # noqa: E402

CORPUS_ROOT = REPO_ROOT / "corpus" / "build"
MANIFEST_ROOT = REPO_ROOT / "vendor" / "openssl-symbols"

# Per-library naming conventions, as the plan describes them. Each is a
# prefix rule a human can check, not a learned classifier — a wrong
# attribution should be obvious from the rule that produced it.
_LIBRARY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("openssl", "EVP_"),
    ("openssl", "SSL_"),
    ("boringssl", "EVP_"),
    ("mbedtls", "mbedtls_"),
    ("wolfssl", "wc_"),
    ("libsodium", "crypto_"),
    ("nss", "PK11_"),
)

# Algorithm tokens worth looking for inside a symbol name. Deliberately the
# vocabulary the profiles already use, so the report answers "which existing
# profile could this strengthen" rather than inventing new identities.
_ALGORITHM_TOKENS = (
    "aes",
    "des",
    "rc4",
    "rc2",
    "blowfish",
    "camellia",
    "aria",
    "seed",
    "sm4",
    "chacha",
    "poly1305",
    "md5",
    "md4",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "sha3",
    "shake",
    "keccak",
    "blake2",
    "ripemd",
    "rsa",
    "dsa",
    "dh",
    "ecdsa",
    "ecdh",
    "ed25519",
    "ed448",
    "x25519",
    "x448",
    "curve25519",
    "hmac",
    "pbkdf2",
    "hkdf",
    "scrypt",
    "argon2",
    "ml_kem",
    "ml_dsa",
    "mlkem",
    "mldsa",
    "slh_dsa",
    "kyber",
    "dilithium",
    "gost",
    "idea",
    "cast",
    "whirlpool",
)

_NOISE = re.compile(r"^(_|\.|\$)")

# One split rule, shared, so tokenizing and ordering cannot drift apart.
_SPLIT = r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Za-z])(?=[0-9])"

# Block-cipher modes. Used to disambiguate algorithm names that are also
# ordinary English words: the SEED cipher spells itself `EVP_seed_cbc`, so a
# mode next to it is what distinguishes it from a random seed.
_CIPHER_MODES = frozenset(
    {"cbc", "ecb", "cfb", "cfb1", "cfb8", "cfb64", "ofb", "ctr", "gcm", "ccm", "xts", "wrap"}
)

# Algorithm tokens that are also ordinary words, and so may only be attributed
# with corroboration. Measured on the corpus: `seed` produced 29 attributions
# and **all 29 were random seeds** (`EVP_PKEY_get_private_seed`,
# `crypto_box_seed_keypair`, `MLDSA44_private_key_from_seed`) — not one was the
# SEED block cipher. See docs/research/0004-attribution-rule-validation.md.
_NEEDS_MODE = frozenset({"seed", "idea"})


def corpus_symbols() -> dict[str, set[str]]:
    """library -> every symbol name its unstripped artifacts define."""
    if not CORPUS_ROOT.is_dir():
        raise SystemExit(f"no corpus at {CORPUS_ROOT} — run `make corpus` first")
    found: dict[str, set[str]] = defaultdict(set)
    for path in sorted(CORPUS_ROOT.rglob("*.a")):
        if ".stripped." in path.name:
            # Stripping removes the archive index and `.symtab` alike, so a
            # stripped artifact contributes nothing here. That is a fact
            # about the harvest, not a gap: the whole point of the constant
            # markers in `profiles.py` is reaching those builds.
            continue
        library = path.parent.parent.name
        found[library].update(read_symbols(path.read_bytes()).names)
    return found


def manifest_symbols() -> set[str]:
    """OpenSSL's published exports, from the tagged snapshot.

    The tagged file, not the `master` one: `master` renumbers every entry's
    introducing version, which is irrelevant to membership but is the trap
    recorded in the expansion plan, and reading the same file both places
    keeps the two uses consistent.
    """
    if not MANIFEST_ROOT.is_dir():
        return set()
    snapshots = sorted(p for p in MANIFEST_ROOT.iterdir() if p.is_dir())
    if not snapshots:
        return set()
    latest = snapshots[-1]
    names: set[str] = set()
    for candidate in ("libcrypto-3.5.8.num", "libcrypto.num", "libssl.num"):
        path = latest / candidate
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if parts:
                names.add(parts[0])
    return names


def label(symbol: str, library: str, observed: bool, documented: bool) -> str:
    if documented and observed:
        return "confirmed"
    if documented:
        return "documented_not_observed"
    if observed:
        return "observed_undocumented"
    return "absent"


def _tokenize(symbol: str) -> set[str]:
    """Split a symbol into its name parts.

    Substring matching is not good enough and the corpus says so loudly:
    `EVP_CIPHER_get0_description` contains "des", and a substring rule
    attributed 59 such symbols to DES. Splitting on underscores, digit
    boundaries and camelCase humps drops every one of them while keeping
    `EVP_des_ede3_cbc` and `mbedtls_des_setkey_enc`.
    """
    parts = re.split(_SPLIT, symbol)
    tokens = {part.lower() for part in parts if part}
    # Multi-part algorithm names (`ml_kem`, `slh_dsa`) survive the split as
    # adjacent tokens, so rejoin neighbours to recover them.
    ordered = [part.lower() for part in parts if part]
    pairs = list(itertools.pairwise(ordered))
    tokens.update(f"{a}_{b}" for a, b in pairs)
    tokens.update(f"{a}{b}" for a, b in pairs)
    return tokens


def _ordered_parts(symbol: str) -> list[str]:
    return [part.lower() for part in re.split(_SPLIT, symbol) if part]


def _has_adjacent_mode(parts: list[str], token: str) -> bool:
    """A cipher-mode token immediately beside ``token`` in the symbol name."""
    for index, part in enumerate(parts):
        if part != token:
            continue
        neighbours = parts[max(0, index - 1) : index] + parts[index + 1 : index + 2]
        if any(n in _CIPHER_MODES for n in neighbours):
            return True
    return False


def matched_algorithms(symbol: str) -> tuple[str, ...]:
    """Every algorithm this symbol names, most-significant first.

    Returning the set rather than one token is the point: `EVP_hpke_hkdf_sha256`
    names two algorithms and reporting only one loses real information. Three
    rules, each of which fixes a measured defect (dossier 0004):

    - **A token that is a proper substring of another match is dropped.** `dsa`
      is a substring of `ml_dsa`, and the old first-match-wins rule reported
      every `EVP_pkey_ml_dsa_44` as classical DSA — a post-quantum signature
      attributed to the quantum-vulnerable algorithm it exists to replace.
    - **Common words need corroboration.** See `_NEEDS_MODE`.
    - **Order is by position in the symbol, not by position in a hand-written
      list.** These APIs name the primary algorithm first and its parameters
      after (`crypto_kdf_hkdf_sha256_extract`, `EVP_aead_aes_128_ctr_hmac_sha256`),
      so the earliest match is the subject. The old list order attributed all
      24 HKDF symbols in the corpus to their hash.
    """
    tokens = _tokenize(symbol)
    matched = [token for token in _ALGORITHM_TOKENS if token in tokens]
    if not matched:
        return ()

    # Adjacency, not mere presence. `EVP_seed_cbc` names the SEED cipher in a
    # mode; `mbedtls_ctr_drbg_seed` is a CTR-DRBG being seeded, and a rule that
    # only asked "is any mode token somewhere in this symbol" accepted it --
    # found by the X3 harness, which had it as ground truth for a SEED cipher
    # mbedTLS does not implement.
    parts = _ordered_parts(symbol)
    matched = [t for t in matched if t not in _NEEDS_MODE or _has_adjacent_mode(parts, t)]
    # `dsa` loses to `ml_dsa`; `sha256` does not lose to `sha3`, since neither
    # contains the other.
    matched = [t for t in matched if not any(t != other and t in other for other in matched)]
    if not matched:
        return ()

    compact = symbol.lower().replace("_", "")

    def position(token: str) -> tuple[int, int]:
        found = compact.find(token.replace("_", ""))
        # Ties (`ml_dsa` and `mldsa` start at the same place) go to the longer,
        # more specific spelling.
        return (found if found >= 0 else len(compact), -len(token))

    return tuple(sorted(matched, key=position))


def algorithm_of(symbol: str) -> str | None:
    """The single most significant algorithm a symbol names, or ``None``.

    Kept for callers that want one answer; `matched_algorithms` is the honest
    one when a symbol names a construction and its parameters both.
    """
    matched = matched_algorithms(symbol)
    return matched[0] if matched else None


def in_public_prefix(symbol: str, library: str) -> bool:
    """Whether a symbol sits under the library's main public-API prefix.

    Reported, not enforced. It used to gate `is_crypto_shaped`, and measuring
    that showed it discarding ~1,500 genuine symbols across two libraries:
    1,129 in OpenSSL and 381 in BoringSSL, a sample of which is
    `RC2_ofb64_encrypt`, `SHA1_Update`, `DES_set_key_unchecked`,
    `PKCS5_PBKDF2_HMAC_SHA1` — the entire classic low-level API, plus
    BoringSSL's whole `MLDSA*_`/`MLKEM*_` post-quantum surface. A library with
    more than one naming convention loses whole families to an allow-list, and
    requiring an algorithm token as a *word* is already the strong filter.
    See docs/research/0004-attribution-rule-validation.md.
    """
    prefixes = [p for lib, p in _LIBRARY_PREFIXES if lib == library]
    return not prefixes or any(symbol.startswith(p) for p in prefixes)


def is_crypto_shaped(symbol: str, library: str) -> bool:
    if _NOISE.match(symbol):
        return False
    return bool(matched_algorithms(symbol))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", help="propose symbols for one registry_ref")
    parser.add_argument(
        "--unattributed",
        action="store_true",
        help="crypto-shaped symbols no profile claims",
    )
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args(argv)

    observed = corpus_symbols()
    documented = manifest_symbols()
    claimed = {s for profile in ALL_PROFILES for s in profile.symbols}

    if args.profile:
        profile = next((p for p in ALL_PROFILES if p.registry_ref == args.profile), None)
        if profile is None:
            raise SystemExit(f"no profile named {args.profile!r}")
        token = algorithm_of(profile.registry_ref) or profile.registry_ref.split("-")[0]
        print(f"candidates for {profile.registry_ref} (token {token!r}); already claims:")
        for existing in profile.symbols:
            libraries = sorted(lib for lib, names in observed.items() if existing in names)
            state = label(existing, "", bool(libraries), existing in documented)
            print(f"   {state:24} {existing}  {libraries}")
        print()
        rows: list[tuple[str, str, list[str]]] = []
        for library, names in sorted(observed.items()):
            for symbol in sorted(names):
                if symbol in claimed or not is_crypto_shaped(symbol, library):
                    continue
                if algorithm_of(symbol) != token:
                    continue
                rows.append((label(symbol, library, True, symbol in documented), symbol, [library]))
        for state, symbol, libraries in rows[: args.limit]:
            print(f"   {state:24} {symbol}  {libraries}")
        print(f"\n{len(rows)} candidate(s); showing {min(len(rows), args.limit)}")
        return 0

    if args.unattributed:
        by_algorithm: dict[str, set[str]] = defaultdict(set)
        for library, names in observed.items():
            for symbol in names:
                if symbol in claimed or not is_crypto_shaped(symbol, library):
                    continue
                matched = algorithm_of(symbol)
                if matched is not None:
                    by_algorithm[matched].add(symbol)
        profiled = {algorithm_of(p.registry_ref) for p in ALL_PROFILES}
        print("crypto-shaped symbols no profile claims, by algorithm token:")
        for token, symbols in sorted(by_algorithm.items(), key=lambda kv: -len(kv[1])):
            mark = " " if token in profiled else "*"
            print(f"  {mark} {token:12} {len(symbols):5}  e.g. {sorted(symbols)[:3]}")
        print("\n* = no profile carries this algorithm at all")
        return 0

    total = sum(len(v) for v in observed.values())
    print(f"corpus symbols: {total} across {len(observed)} libraries")
    for library, names in sorted(observed.items()):
        crypto = {s for s in names if is_crypto_shaped(s, library)}
        print(f"   {library:12} {len(names):6} symbols, {len(crypto):5} crypto-shaped")
    print(f"\nOpenSSL manifest: {len(documented)} documented exports")
    counts: dict[str, int] = defaultdict(int)
    for symbol in observed.get("openssl", set()):
        if is_crypto_shaped(symbol, "openssl"):
            counts[label(symbol, "openssl", True, symbol in documented)] += 1
    for name in sorted(counts):
        print(f"   {name:24} {counts[name]}")
    only_documented = sum(
        1
        for s in documented
        if s not in observed.get("openssl", set()) and algorithm_of(s) is not None
    )
    print(f"   documented_not_observed  {only_documented}")
    print(f"\nprofiles claim {len(claimed)} symbols today")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
