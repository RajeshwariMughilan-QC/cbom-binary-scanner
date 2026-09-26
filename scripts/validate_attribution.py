#!/usr/bin/env python3
"""Validates `harvest_symbols.py`'s attribution rules against the corpus.

**The gap this closes.** Phase C's acceptance gate asks for the attribution
rules to be "validated against a held-out corpus slice". They cannot be, as
written: every library with built artifacts (boringssl, libsodium, mbedtls,
openssl, wolfssl) is a library the rules were authored against, and the four
that could serve as a held-out slice — botan, gnutls, libtomcrypt, nss — have
recipes but no builds. So the literal gate is blocked on `make corpus`.

What *is* possible without new builds, and is what this script does:

- **Leave-one-library-out.** Rebuild the token vocabulary from four libraries
  and measure how much of the fifth it still attributes. This is a real
  generalisation estimate — weaker than a true holdout, because the rule
  *mechanism* was still designed with all five in view, but it directly
  measures the leakage the gate is worried about.
- **Token evidence breadth.** A token evidenced by exactly one library could
  only have been written by looking at that library. A token evidenced by none
  is unfalsifiable here: it may be wrong and nothing in the corpus would say so.
- **Order dependence.** `algorithm_of` returns the *first* match from a
  hand-ordered list, so a symbol naming two algorithms is attributed by list
  position rather than by anything about the symbol.
- **Common-word precision.** Some algorithm names are ordinary English. The
  tokenizer already defeats substring matches (`EVP_CIPHER_get0_description`
  no longer reads as DES), but it cannot help where the whole word collides.

Exit code is non-zero when a threshold is breached, so this can gate CI once
the numbers are where they should be.

    python scripts/validate_attribution.py            # report
    python scripts/validate_attribution.py --check    # enforce thresholds
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import harvest_symbols as harvest  # noqa: E402

# Minimum share of a held-out library's crypto symbols that a vocabulary built
# from the other four must still attribute. Set from the measured floor
# (mbedtls, 91.8%) less a small margin, so a real regression trips it but
# ordinary corpus churn does not.
_MIN_LOO_RECALL = 0.90

# Tokens that are ordinary English words and so cannot be attributed on the
# name alone. `seed` is the live example: the SEED block cipher spells itself
# `EVP_seed_cbc`, but `seed` also appears in `EVP_PKEY_get_private_seed` and
# `crypto_box_..._seed_keypair`, which are random seeds and not SEED at all.
_COMMON_WORD_TOKENS = ("seed", "idea", "cast", "dh")


def _matched_tokens(symbol: str) -> list[str]:
    """Every algorithm token a symbol matches, in vocabulary order.

    `harvest.algorithm_of` returns only the first of these; the difference is
    what this script measures.
    """
    return list(harvest.matched_algorithms(symbol))


def _crypto_symbols_by_library() -> dict[str, dict[str, list[str]]]:
    """library -> {symbol: every token it matches}, for crypto-shaped symbols."""
    observed = harvest.corpus_symbols()
    result: dict[str, dict[str, list[str]]] = {}
    for library in sorted(observed):
        hits: dict[str, list[str]] = {}
        for symbol in sorted(observed[library]):
            if harvest._NOISE.match(symbol):
                continue
            matched = _matched_tokens(symbol)
            if matched:
                hits[symbol] = matched
        result[library] = hits
    return result


def _token_evidence(per_library: dict[str, dict[str, list[str]]]) -> dict[str, set[str]]:
    evidence: dict[str, set[str]] = defaultdict(set)
    for library, hits in per_library.items():
        for tokens in hits.values():
            for token in tokens:
                evidence[token].add(library)
    return evidence


def report(per_library: dict[str, dict[str, list[str]]]) -> list[str]:
    """Prints the four measurements. Returns the list of threshold breaches."""
    failures: list[str] = []
    evidence = _token_evidence(per_library)
    vocabulary = harvest._ALGORITHM_TOKENS

    print("=" * 74)
    print("TOKEN EVIDENCE BREADTH")
    print("=" * 74)
    unevidenced = [t for t in vocabulary if not evidence[t]]
    single = {t: next(iter(evidence[t])) for t in vocabulary if len(evidence[t]) == 1}
    print(f"  vocabulary: {len(vocabulary)} tokens")
    print(f"  unevidenced in this corpus (unfalsifiable here): {len(unevidenced)}")
    print(f"      {', '.join(unevidenced)}")
    print(f"  evidenced by exactly one library (authored from it): {len(single)}")
    for token, library in sorted(single.items(), key=lambda item: (item[1], item[0])):
        print(f"      {token:<12} only in {library}")

    print()
    print("=" * 74)
    print("LEAVE-ONE-LIBRARY-OUT GENERALISATION")
    print("=" * 74)
    print(f"  {'HELD OUT':<12} {'SYMBOLS':>8} {'FOUND':>8} {'RECALL':>8}   ONLY-HERE TOKENS")
    for held_out, hits in per_library.items():
        trained = {t for t, libs in evidence.items() if libs - {held_out}}
        found = sum(1 for tokens in hits.values() if any(t in trained for t in tokens))
        missed = sorted({t for tokens in hits.values() for t in tokens} - trained)
        recall = found / len(hits) if hits else 1.0
        # A shortfall caused entirely by tokens this corpus evidences in one
        # library is a corpus-breadth problem, not a rule defect: nothing about
        # the rules could have generalised an algorithm no other library
        # implements. BoringSSL is currently the only corpus library with
        # post-quantum symbols, which is why holding it out costs ~12 points.
        # Separating the two is the difference between "build another library"
        # and "the attribution logic is wrong".
        explained = all(t in single for t in missed)
        flag = ""
        if recall < _MIN_LOO_RECALL:
            flag = "  << corpus gap" if explained else "  << BELOW THRESHOLD"
        print(
            f"  {held_out:<12} {len(hits):>8} {found:>8} {recall:>7.1%}"
            f"   {', '.join(missed) or '-'}{flag}"
        )
        if recall < _MIN_LOO_RECALL and not explained:
            failures.append(
                f"leave-one-out recall for {held_out} is {recall:.1%}, below the "
                f"{_MIN_LOO_RECALL:.0%} floor, and not explained by single-sourced "
                f"tokens: {', '.join(t for t in missed if t not in single)}"
            )
        elif recall < _MIN_LOO_RECALL:
            print(
                f"      ^ entirely from tokens only {held_out} evidences "
                f"({', '.join(missed)}) — a corpus-breadth gap (D9), not a rule defect"
            )

    print()
    print("=" * 74)
    print("ORDER DEPENDENCE  (first match from a hand-ordered list wins)")
    print("=" * 74)
    multi = [
        (lib, sym, tokens)
        for lib, hits in per_library.items()
        for sym, tokens in hits.items()
        if len(tokens) > 1
    ]
    total = sum(len(hits) for hits in per_library.values())
    print(
        f"  {len(multi)} of {total} attributed symbols ({len(multi) / total:.1%}) "
        f"name more than one algorithm"
    )
    dropped: Counter[str] = Counter()
    for _, symbol, tokens in multi:
        winner = harvest.algorithm_of(symbol)
        dropped.update(t for t in tokens if t != winner)
    if dropped:
        print("  tokens lost to a higher-priority token, by count:")
        for token, count in dropped.most_common(8):
            evidenced_only_here = [
                s for _, s, t in multi if token in t and harvest.algorithm_of(s) != token
            ]
            print(f"      {token:<12} {count:>4}   e.g. {evidenced_only_here[0][:52]}")
    # A token that is *never* the winner when it appears alongside another is a
    # token this harvest can never propose a symbol for.
    never_wins = sorted(
        token
        for token in dropped
        if not any(harvest.algorithm_of(s) == token for hits in per_library.values() for s in hits)
    )
    if never_wins:
        print(f"  tokens that never win an attribution anywhere: {', '.join(never_wins)}")
        failures.append(
            "these tokens can never be proposed for their own profile because a "
            f"higher-priority token always wins: {', '.join(never_wins)}"
        )

    print()
    print("=" * 74)
    print("SPECIFICITY INVERSION  (a general token beating the specific one)")
    print("=" * 74)
    # `dsa` is a substring of `ml_dsa`, and sits earlier in the list, so every
    # `EVP_pkey_ml_dsa_44` reads as classical DSA. For a post-quantum migration
    # tool that is the worst available failure: the quantum-vulnerable
    # algorithm reported in place of its PQC replacement.
    inversions: list[tuple[str, str, str, str]] = []
    for library, hits in per_library.items():
        for symbol, tokens in hits.items():
            winner = harvest.algorithm_of(symbol)
            if winner is None:
                continue
            for token in tokens:
                if token != winner and winner in token:
                    inversions.append((library, symbol, winner, token))
    if not inversions:
        print("  none")
    else:
        by_pair: Counter[tuple[str, str]] = Counter(
            (winner, specific) for _, _, winner, specific in inversions
        )
        for (winner, specific), count in by_pair.most_common():
            example = next(s for _, s, w, t in inversions if w == winner and t == specific)
            print(
                f"  {count:>4} symbols report {winner!r} where {specific!r} is the "
                f"specific match, e.g. {example}"
            )
        failures.append(
            "specificity inversion: "
            + "; ".join(
                f"{count} symbols reported as {winner!r} instead of {specific!r}"
                for (winner, specific), count in by_pair.most_common()
            )
        )

    print()
    print("=" * 74)
    print("SURFACE EXCLUDED BY THE LIBRARY PREFIX RULE")
    print("=" * 74)
    # The prefix rule is what keeps the harvest to a library's public crypto
    # API, but a library with more than one naming convention loses whole
    # families to it -- BoringSSL's `MLDSA44_*`/`MLKEM768_*` do not start with
    # `EVP_`, so the entire post-quantum surface is invisible.
    observed_all = harvest.corpus_symbols()
    for library in sorted(per_library):
        prefixes = [p for lib, p in harvest._LIBRARY_PREFIXES if lib == library]
        if not prefixes:
            continue
        excluded = [
            symbol
            for symbol in sorted(observed_all[library])
            if not harvest._NOISE.match(symbol)
            and not any(symbol.startswith(prefix) for prefix in prefixes)
            and _matched_tokens(symbol)
        ]
        if not excluded:
            continue
        print(
            f"  {library:<11} {len(excluded):>5} crypto-shaped symbols excluded by "
            f"prefixes {prefixes}"
        )
        for symbol in excluded[:4]:
            print(f"      {symbol}")

    print()
    print("=" * 74)
    print("COMMON-WORD PRECISION")
    print("=" * 74)
    for token in _COMMON_WORD_TOKENS:
        owned = [
            (lib, sym)
            for lib, hits in per_library.items()
            for sym in hits
            if harvest.algorithm_of(sym) == token
        ]
        if not owned:
            continue
        print(f"  {token!r}: {len(owned)} attributions — hand-check required")
        for lib, symbol in owned[:4]:
            print(f"      {lib:<11} {symbol}")
    return failures


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="exit non-zero when a threshold is breached"
    )
    args = parser.parse_args(argv)

    per_library = _crypto_symbols_by_library()
    if not per_library:
        raise SystemExit("no corpus symbols — run `make corpus` first")

    failures = report(per_library)

    print()
    missing = sorted(
        d.name
        for d in (REPO_ROOT / "corpus" / "build").iterdir()
        if d.is_dir() and d.name not in per_library and d.name not in ("go", "kotlin")
    )
    if missing:
        print(
            "NOTE: a true held-out slice needs libraries the rules were never written\n"
            f"      against. These have recipes but no builds: {', '.join(missing)}.\n"
            "      Until they are built, the leave-one-out figure above is the best\n"
            "      available estimate, not the acceptance gate itself."
        )

    if failures:
        print()
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1 if args.check else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
