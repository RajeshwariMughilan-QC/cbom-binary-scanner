"""Compiles the algorithm-name vocabulary that symbol attribution reads.

W1b P1 (docs/plans/w1b-general-attribution.md; dossier 0005). The rules in
`native/symbol_rules.py` recognise an algorithm in a symbol name by its name
tokens. Those tokens used to be a hand-typed list; this script derives them
from five vendored sources instead, and records for every token which source
named it and how it was tied to an algorithm.

Resolution, strongest evidence first — a name is never mapped by guesswork:

1. ``profile``    the token *is* an existing detection profile's name;
2. ``oid``        a source pairs the name with an OID that a profile owns
                  (BouncyCastle's `OID.1.2.840.113549.3.7 -> DESEDE`, OpenSSL's
                  objects.txt) — this is how DESEDE becomes `3des`;
3. ``cyclonedx``  the name *is* a CycloneDX family's pattern head (exactly —
                  `desede` beginning with `des` does not make it DES);
4. ``standalone`` a real algorithm no profile or family covers (Threefish,
                  DSTU 7624, HQC), named after the source that registers it.

Only *simple* names contribute (`TWOFISH`, `GOST28147`, `ML-KEM-768`): a
composite such as `ECIESWITHSHA256ANDAES-CBC` is a combination of tokens the
vocabulary already holds, not a token.

    python scripts/generate_vocabulary.py           # regenerate
    python scripts/generate_vocabulary.py --check   # verify (CI)
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cbom_binary_scanner._internal.x1.identity_generated import (  # noqa: E402
    ALGORITHM_FAMILY_DEFS,
    ALL_OIDS,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES  # noqa: E402

VENDOR = REPO_ROOT / "vendor"
OUTPUT = REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "x1" / "vocabulary_generated.py"

# Primitives whose trailing number is part of the algorithm's identity
# (SHA-224 is not SHA-256); for the rest it is a key size (ARIA-128 is ARIA).
_NUMBER_IS_IDENTITY = frozenset({"hash", "xof", "mac", "kem", "signature"})
_SIMPLE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)?$")
# Words that make a name a composite or a wrapper of another algorithm.
_COMPOSITE_WORDS = ("WITH", "AND", "WRAP", "RFC", "PBE", "BROKEN", "OLD", "INT")
_MIN_TOKEN = 3  # a two-letter token (`OV`, `BF`) is too weak to stand alone
_DOTTED_OID = re.compile(r"^\d+(?:\.\d+)+$")


def _latest(source: str) -> Path:
    snapshots = sorted(p for p in (VENDOR / source).iterdir() if p.is_dir())
    return snapshots[-1]


def _compact(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _base(name: str, number_is_identity: bool) -> str:
    """`ARIA-128` -> aria; `SHA-224` -> sha224; `ML-KEM-768` -> mlkem when
    the number is a parameter set, `sntrup761` kept whole (no separator)."""
    parts = name.split("-")
    while len(parts) > 1 and not number_is_identity and parts[-1].isdigit():
        parts.pop()
    return _compact("-".join(parts))


# --- profiles and OIDs: the canonical side ---------------------------------


def _profile_refs() -> tuple[set[str], dict[str, str]]:
    """Profile names, and OID -> the name the scanner already reports for that
    OID (profile first, then the compiled OID index), so a symbol finding and
    an OID finding for one algorithm carry the same name."""
    from cbom_binary_scanner._internal.x1.compiled import OID_SCAN_INDEX

    refs = {p.registry_ref for p in ALL_PROFILES}
    by_oid = {a.oid: a.registry_ref for a in OID_SCAN_INDEX.values()}
    by_oid.update({oid: p.registry_ref for p in ALL_PROFILES for oid in p.oids})
    return refs, by_oid


# --- sources ---------------------------------------------------------------


def _cyclonedx_heads() -> list[tuple[str, str, str]]:
    """(name, family, primitive) for each pattern head, alternations expanded
    in the head only (`SHA-(224|256)` -> SHA-224, SHA-256)."""
    heads: list[tuple[str, str, str]] = []
    for family in ALGORITHM_FAMILY_DEFS:
        for variant in family.variants:
            head = re.split(r"[\[{]", variant.pattern, maxsplit=1)[0].rstrip("-_")
            expanded = [head]
            # every `(a|b)` group in the head, so SLH-DSA-(SHA2|SHAKE)-(128s|…)
            # yields each real parameter-set name, never a half-expanded one
            while any("(" in name for name in expanded):
                grown = []
                for name in expanded:
                    match = re.search(r"\(([^()]*)\)", name)
                    if match is None:
                        grown.append(name)
                        continue
                    grown.extend(
                        name[: match.start()] + option + name[match.end() :]
                        for option in match.group(1).split("|")
                    )
                expanded = grown
            primitive = variant.primitive or ""
            heads.extend((name, family.family, primitive) for name in expanded if name)
    return heads


def _bouncycastle() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """(service, name) for registered implementations, and (alias, target)."""
    names, aliases = [], []
    path = _latest("bouncycastle-provider") / "registrations.tsv"
    for line in path.read_text(encoding="utf-8").splitlines():
        fields = line.split("\t")
        if len(fields) == 2:
            names.append((fields[0], fields[1]))
        elif len(fields) == 3:
            aliases.append((fields[1], fields[2]))
    return names, aliases


def _liboqs() -> list[str]:
    root = _latest("liboqs")
    text = (root / "kem.h").read_text(encoding="utf-8") + (root / "sig.h").read_text(
        encoding="utf-8"
    )
    return re.findall(r'#define OQS_(?:KEM|SIG)_alg_\w+\s+"([^"]+)"', text)


_BC_SERVICES = frozenset(
    {"Cipher", "MessageDigest", "Mac", "KEM", "KeyAgreement", "Signature", "KeyPairGenerator"}
)
_BC_SERVICE_PRIMITIVE = {
    "Cipher": "block-cipher",
    "MessageDigest": "hash",
    "Mac": "mac",
    "KEM": "kem",
    "KeyAgreement": "key-agree",
    "Signature": "signature",
    "KeyPairGenerator": "signature",
}


def _simple(name: str) -> bool:
    upper = name.upper()
    return bool(_SIMPLE_NAME.match(name)) and not any(w in upper for w in _COMPOSITE_WORDS)


# --- compile ---------------------------------------------------------------


def compile_vocabulary() -> list[tuple[str, str, str, str]]:
    """(token, registry_ref, resolution, sources), one row per token."""
    profile_refs, ref_by_oid = _profile_refs()
    compact_profiles = {_compact(r): r for r in profile_refs}
    cyclonedx = _cyclonedx_heads()
    # Exact heads only: `desede` starting with `des` does not make it DES.
    head_labels = {
        _base(name, primitive in _NUMBER_IS_IDENTITY): _label(
            name, primitive in _NUMBER_IS_IDENTITY
        )
        for name, _family, primitive in cyclonedx
    }

    candidates: dict[str, set[str]] = defaultdict(set)  # token -> sources

    def offer(name: str, source: str, primitive: str) -> str | None:
        token = _base(name, primitive in _NUMBER_IS_IDENTITY)
        if len(token) < _MIN_TOKEN or token.isdigit():
            return None
        candidates[token].add(source)
        # `DSTU7564-256` is an identity, but symbols spell the family
        # (`dstu7564_init`): offer the base too when it is distinctive.
        stripped = _base(name, False)
        if stripped != token and _distinctive(stripped):
            candidates[stripped].add(source)
        return token

    for name, _family, primitive in cyclonedx:
        offer(name, "cyclonedx", primitive)

    bc_names, bc_aliases = _bouncycastle()
    for service, name in bc_names:
        if service in _BC_SERVICES and _simple(name):
            offer(name, "bouncycastle", _BC_SERVICE_PRIMITIVE[service])

    for name in _liboqs():
        head = re.split(r"-(?=\d)|_", name, maxsplit=1)[0]
        offer(head, "liboqs", "kem")

    oid_names: dict[str, set[str]] = defaultdict(set)  # compact name -> OIDs
    for entry in ALL_OIDS:
        for published in (entry.short_name, entry.long_name):
            if published:
                oid_names[_compact(published)].add(entry.oid)
    for alias, target in bc_aliases:
        oid = alias[4:] if alias.startswith("OID.") else alias
        if _DOTTED_OID.match(oid):
            oid_names[_compact(target)].add(oid)

    rows = []
    for token, sources in sorted(candidates.items()):
        if token in compact_profiles:
            rows.append((token, compact_profiles[token], "profile", sources))
            continue
        owners = {ref_by_oid[o] for o in oid_names.get(token, ()) if o in ref_by_oid}
        if len(owners) == 1:
            rows.append((token, owners.pop(), "oid", sources | {"oid"}))
            continue
        if token in head_labels:
            rows.append((token, head_labels[token], "cyclonedx", sources))
            continue
        rows.append((token, token, "standalone", sources))

    # Aliases (RIJNDAEL -> AES) take their target's resolution.
    resolved = {token: ref for token, ref, _r, _s in rows}
    for alias, target in bc_aliases:
        alias_token, target_token = _compact(alias), _compact(target)
        if (
            _simple(alias)
            and not alias.startswith("OID.")
            and not _DOTTED_OID.match(alias)
            and len(alias_token) >= _MIN_TOKEN
            and alias_token not in resolved
            and target_token in resolved
        ):
            resolved[alias_token] = resolved[target_token]
            rows.append((alias_token, resolved[target_token], "alias", {"bouncycastle"}))

    rows = _drop_composites(rows)
    rows = _drop_ambiguous_aliases(rows)
    return sorted((t, r, how, "+".join(sorted(s))) for t, r, how, s in rows)


# Suffix words that make a token a construction over another algorithm.
_CONSTRUCTION_SUFFIXES = frozenset(
    {"mac", "cmac", "gmac", "hmac", "kw", "kwp", "wrap", "pad", "ccm", "gcm", "ccmmac"}
)


def _drop_composites(
    rows: list[tuple[str, str, str, set[str]]],
) -> list[tuple[str, str, str, set[str]]]:
    """`aescmac`, `desedemac64`, `blake2b160hmac`: a known token followed by a
    construction word or another known token is a combination, not a word —
    symbol names spell it as two parts the rules already join."""
    tokens = {row[0] for row in rows}
    kept = []
    for row in rows:
        token = row[0]
        composite = any(
            token[:i] in tokens
            and (token[i:].rstrip("0123456789") in _CONSTRUCTION_SUFFIXES or token[i:] in tokens)
            for i in range(_MIN_TOKEN, len(token) - 1)
        )
        if not composite or row[2] == "profile":
            kept.append(row)
    return kept


def _drop_ambiguous_aliases(
    rows: list[tuple[str, str, str, set[str]]],
) -> list[tuple[str, str, str, set[str]]]:
    """BouncyCastle aliases `SHA` to SHA-1; as a token it would claim every
    `sha` in every symbol (`sha` + 256 included). An alias that is a strict
    prefix of a token naming something else is dropped."""
    refs = {row[0]: row[1] for row in rows}
    kept = []
    for row in rows:
        token, ref, how = row[0], row[1], row[2]
        ambiguous = how == "alias" and any(
            other != token and other.startswith(token) and other_ref != ref
            for other, other_ref in refs.items()
        )
        if not ambiguous:
            kept.append(row)
    return kept


def _distinctive(token: str) -> bool:
    return len(token) >= 4 and (any(c.isdigit() for c in token) or len(token) >= 5)


def _label(name: str, number_is_identity: bool) -> str:
    """A pattern head as a registry name in the scanner's own style: lower
    case, hyphens kept, key sizes dropped (`SHA-224` -> sha-224, `ARIA-128` ->
    aria, `ML-KEM-768` -> ml-kem-768)."""
    parts = name.split("-")
    while len(parts) > 1 and not number_is_identity and parts[-1].isdigit():
        parts.pop()
    return "-".join(parts).lower()


def render(rows: list[tuple[str, str, str, str]]) -> str:
    lines = [
        '"""Algorithm-name vocabulary — generated by `scripts/generate_vocabulary.py`;',
        "do not edit by hand.",
        "",
        "Each row: (token, registry_ref, resolution, sources). `resolution` says how",
        "the name was tied to an algorithm: `profile` (it is a profile name), `oid` (a",
        "source pairs it with a profile's OID), `cyclonedx` (a family pattern head),",
        "`alias` (a BouncyCastle alias of a resolved name), `standalone` (a real",
        "algorithm no profile or family covers). Sources: vendor/cyclonedx-cryptography-",
        "defs, vendor/openssl-objects (via OIDs), vendor/bouncycastle-provider,",
        "vendor/liboqs.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "VOCABULARY: tuple[tuple[str, str, str, str], ...] = (",
        *(f"    {row!r}," for row in rows),
        ")",
        "",
    ]
    source = "\n".join(lines)
    completed = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
        [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
        input=source.encode("utf-8"),
        capture_output=True,
        check=True,
    )
    return completed.stdout.decode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the file is up to date")
    args = parser.parse_args(argv)
    rows = compile_vocabulary()
    rendered = render(rows)
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != rendered:
            print(f"{OUTPUT} is stale — run scripts/generate_vocabulary.py")
            return 1
        print(f"{OUTPUT} is up to date ({len(rows)} tokens)")
        return 0
    OUTPUT.write_bytes(rendered.encode("utf-8"))
    counts: dict[str, int] = defaultdict(int)
    for _token, _ref, how, _sources in rows:
        counts[how] += 1
    print(f"wrote {OUTPUT}: {len(rows)} tokens ({dict(sorted(counts.items()))})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
