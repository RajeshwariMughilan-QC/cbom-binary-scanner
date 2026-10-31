"""Harvest crypto symbols from the corpus and label them by source agreement (Phase C).

Profiles carried ~2 hand-written symbols each; the corpus (static archives,
read via `native/ar_archive.py`) has many more. Each symbol is labelled:
- `confirmed`: in an upstream export manifest and in a built artifact.
- `documented_not_observed`: manifest only.
- `observed_undocumented`: corpus only (often better, version-specific fingerprints).

Only OpenSSL publishes a manifest, so other libraries' symbols are always
`observed_undocumented`.

This script only reports; a person reviews before anything is added to a profile.

    python scripts/harvest_symbols.py                 # summary
    python scripts/harvest_symbols.py --profile aes   # candidates for one profile
    python scripts/harvest_symbols.py --unattributed  # crypto symbols no profile claims
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.native import symbol_rules  # noqa: E402
from cbom_binary_scanner._internal.native.ar_archive import read_symbols  # noqa: E402
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES  # noqa: E402

# The rules live in the package since W1b P2; bound here because
# scripts/evaluate.py and validate_attribution.py read them through this module.
_ALGORITHM_TOKENS = symbol_rules._ALGORITHM_TOKENS
_NOISE = symbol_rules._NOISE
_is_bare_name = symbol_rules._is_bare_name
algorithm_of = symbol_rules.algorithm_of
matched_algorithms = symbol_rules.matched_algorithms
registry_ref_of = symbol_rules.registry_ref_of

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
    ("nss", "CKM_"),
    ("nettle", "nettle_"),
    ("libgcrypt", "gcry_"),
    ("botan", "botan_"),
    ("libtomcrypt", "_desc"),
    ("libressl", "EVP_"),
)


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
    """OpenSSL's exported symbols, from the tagged snapshot (`master` renumbers versions)."""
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
    # Dossier 0011: LibreSSL and libsodium publish export lists too (ISC-family
    # licences, read from the vendored COPYING/LICENSE). GnuTLS (LGPL) and NSS
    # (MPL) lists are not vendored; their exports come from the corpus .dynsym.
    for vendor_dir, filename in (
        ("libressl-symbols", "Symbols.list"),
        ("libsodium-symbols", "emscripten-symbols.def"),
    ):
        root = REPO_ROOT / "vendor" / vendor_dir
        for snapshot in sorted(root.glob("*/"))[-1:]:
            path = snapshot / filename
            if path.is_file():
                for line in path.read_text(encoding="utf-8").splitlines():
                    parts = line.split()
                    if parts:
                        names.add(parts[0].removeprefix("_"))  # emscripten adds "_"
    return names


def label(symbol: str, library: str, observed: bool, documented: bool) -> str:
    if documented and observed:
        return "confirmed"
    if documented:
        return "documented_not_observed"
    if observed:
        return "observed_undocumented"
    return "absent"


def in_public_prefix(symbol: str, library: str) -> bool:
    """True if a symbol is under the library's main public prefix. Reported, not enforced.

    As a filter it dropped ~1,500 real symbols (1,129 OpenSSL, 381 BoringSSL),
    e.g. `RC2_ofb64_encrypt`, `SHA1_Update` and BoringSSL's `MLDSA*_`/`MLKEM*_`.
    See docs/research/0004-attribution-rule-validation.md.
    """
    prefixes = [p for lib, p in _LIBRARY_PREFIXES if lib == library]
    # a leading "_" marks a suffix convention (LibTomCrypt `aes_desc`)
    return not prefixes or any(
        symbol.endswith(p) if p.startswith("_") else symbol.startswith(p) for p in prefixes
    )


def is_crypto_shaped(symbol: str, library: str) -> bool:
    if _NOISE.match(symbol):
        return False
    return bool(matched_algorithms(symbol))


# --- W1: from proposals to a generated attribution table --------------------
#
# docs/plans/coverage-leadership-roadmap.md, W1 P3-P4. Everything above
# proposes; `--write` turns the same rules into
# `x1/symbols_generated.py`, which `scripts/compile_x1.py` merges into
# `SYMBOL_ATTRIBUTION`. Each emitted marker keeps the libraries it was seen in
# and its source-agreement label, so a wrong attribution traces to its rule.

GENERATED = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "symbols_generated.py"


def shared_object_exports() -> dict[str, set[str]]:
    """library -> names its shared objects export (`.dynsym`, kept in stripped `.so` files)."""
    import lief

    lief.logging.disable()
    found: dict[str, set[str]] = defaultdict(set)
    for path in sorted(CORPUS_ROOT.rglob("*.so*")):
        if not path.is_file():
            continue
        binary = lief.parse(str(path))
        if not isinstance(binary, lief.ELF.Binary):
            continue  # the corpus's shared objects are all ELF
        library = path.parent.parent.name
        found[library].update(str(s.name) for s in binary.exported_symbols if s.name)
    return found


def _candidate_markers(symbol: str) -> list[str]:
    """Markers for a symbol: the name, or an Itanium-mangled name's components."""
    if symbol.startswith("_Z"):
        from cbom_binary_scanner._internal.native.api_markers import itanium_markers

        return sorted(m.decode("ascii", "replace") for m in itanium_markers(symbol.encode()))
    return [symbol]


def harvest_table(exclude: str | None = None) -> list[tuple[str, str, str, str]]:
    """`(marker, registry_ref, libraries, label)` per attributable marker.

    Markers attributed to two different algorithms are dropped."""
    observed = corpus_symbols()
    for library, names in shared_object_exports().items():
        observed.setdefault(library, set()).update(names)
    documented = manifest_symbols()
    if exclude is not None:
        # Leave-one-library-out (scripts/validate_harvest.py): the held-out
        # library contributes nothing, its upstream manifest included.
        observed.pop(exclude, None)
        if exclude == "openssl":
            documented = set()
    refs: dict[str, set[str]] = defaultdict(set)
    libraries: dict[str, set[str]] = defaultdict(set)
    for library, names in observed.items():
        for symbol in names:
            for marker in _candidate_markers(symbol):
                ref = registry_ref_of(marker, library)
                if ref is not None and not _is_bare_name(marker, ref):
                    refs[marker].add(ref)
                    libraries[marker].add(library)
    for symbol in documented:
        ref = registry_ref_of(symbol)
        if ref is not None and symbol not in refs and not _is_bare_name(symbol, ref):
            refs[symbol].add(ref)
    rows = []
    for marker, marker_refs in sorted(refs.items()):
        if len(marker_refs) != 1:
            continue
        libs = libraries.get(marker, set())
        state = label(marker, "", bool(libs), marker in documented)
        rows.append((marker, next(iter(marker_refs)), "+".join(sorted(libs)) or "openssl", state))
    return rows


def render_generated(rows: list[tuple[str, str, str, str]]) -> str:
    lines = [
        '"""Corpus-harvested symbol attributions — generated by',
        "`scripts/harvest_symbols.py --write`; do not edit by hand.",
        "",
        "Each row: (marker, registry_ref, libraries it was observed in, source",
        "agreement). `scripts/compile_x1.py` merges these into",
        "`compiled.SYMBOL_ATTRIBUTION` beneath every profile-declared symbol.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "HARVESTED_SYMBOLS: tuple[tuple[str, str, str, str], ...] = (",
        *(f"    {row!r}," for row in rows),
        ")",
        "",
    ]
    source = "\n".join(lines)
    # Bytes, not text=True: text mode would encode with the Windows code page.
    formatted = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
        [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(GENERATED), "-"],
        input=source.encode("utf-8"),
        capture_output=True,
        check=True,
    )
    return formatted.stdout.decode("utf-8")


def write_or_check(check: bool) -> int:
    if not CORPUS_ROOT.is_dir():
        print(f"no corpus at {CORPUS_ROOT} — {GENERATED.name} not regenerated (skipped)")
        return 0
    rendered = render_generated(harvest_table())
    if check:
        current = GENERATED.read_text(encoding="utf-8") if GENERATED.exists() else ""
        if current != rendered:
            print(f"{GENERATED} is stale — run scripts/harvest_symbols.py --write")
            return 1
        print(f"{GENERATED} is up to date")
        return 0
    GENERATED.write_bytes(rendered.encode("utf-8"))
    print(f"wrote {GENERATED}: {rendered.count(chr(10) + '    (')} attributed markers")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate symbols_generated.py")
    parser.add_argument("--check", action="store_true", help="verify symbols_generated.py")
    parser.add_argument("--profile", help="propose symbols for one registry_ref")
    parser.add_argument(
        "--unattributed",
        action="store_true",
        help="crypto-shaped symbols no profile claims",
    )
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args(argv)
    if args.write or args.check:
        return write_or_check(check=args.check)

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
