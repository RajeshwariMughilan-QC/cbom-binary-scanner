"""Every derived constant is checked against an independently-published
reference value, not just that the derivation runs — the same discipline
`test_profiles.py`/`test_materializer.py` already apply. FIPS 180-4's own
published SHA-256/384/512 initial hash values (RFC 3174 §6.1 for SHA-1)
are the independent source these tests compare against.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.derivations import (
    SHA1_INITIAL_HASH,
    compute_sha256_initial_hash,
    compute_sha384_initial_hash,
    compute_sha512_initial_hash,
)

# Published FIPS 180-4 initial hash values, as independent reference vectors
# (not derived from this project's own code) — words in big-endian display
# order, since that's how the standard and every implementation's source
# comments present them.
_SHA256_IV_WORDS_BE = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_SHA384_IV_WORDS_BE = (
    0xCBBB9D5DC1059ED8,
    0x629A292A367CD507,
    0x9159015A3070DD17,
    0x152FECD8F70E5939,
    0x67332667FFC00B31,
    0x8EB44A8768581511,
    0xDB0C2E0D64F98FA7,
    0x47B5481DBEFA4FA4,
)
_SHA512_IV_WORDS_BE = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)
_SHA1_IV_WORDS_BE = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


def _words_be(data: bytes, word_bytes: int) -> tuple[int, ...]:
    """Recombines the little-endian-stored word bytes back into big-endian
    integers, independently of how `derivations.py` produced them — proves
    the *value* is right, not just that decoding your own encoding is a
    no-op."""
    return tuple(
        int.from_bytes(data[i : i + word_bytes], "little") for i in range(0, len(data), word_bytes)
    )


def test_sha256_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(compute_sha256_initial_hash(), 4) == _SHA256_IV_WORDS_BE


def test_sha384_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(compute_sha384_initial_hash(), 8) == _SHA384_IV_WORDS_BE


def test_sha512_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(compute_sha512_initial_hash(), 8) == _SHA512_IV_WORDS_BE


def test_sha1_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(SHA1_INITIAL_HASH, 4) == _SHA1_IV_WORDS_BE


def test_sha512_and_sha384_use_genuinely_different_initial_hashes() -> None:
    """SHA-384 is not just truncated SHA-512 — they use different IVs by
    design (anti length-extension cross-attack), so this must never
    accidentally collapse to the same bytes."""
    assert compute_sha384_initial_hash() != compute_sha512_initial_hash()[:48]


def test_sha512_shares_sha256s_primes_visible_in_the_upper_32_bits() -> None:
    """SHA-512 uses the *same* first-eight-primes fractional square roots as
    SHA-256, just 64 bits of fraction instead of 32 — so the upper 32 bits
    of each SHA-512 IV word must equal the corresponding SHA-256 IV word
    exactly. A real, citable cross-check, not a coincidence to assume."""
    sha256_words = _words_be(compute_sha256_initial_hash(), 4)
    sha512_words = _words_be(compute_sha512_initial_hash(), 8)
    for w256, w512 in zip(sha256_words, sha512_words, strict=True):
        assert (w512 >> 32) == w256


def test_sha2_round_constants_match_fips_180_4_published_values() -> None:
    # Known answers transcribed from FIPS 180-4 §4.2.2 and §4.2.3 (first and
    # last words of each table); the tables themselves are derived.
    from cbom_binary_scanner._internal.x1.derivations import (
        compute_sha256_round_constants,
        compute_sha512_round_constants,
    )

    k256 = compute_sha256_round_constants()
    k512 = compute_sha512_round_constants()

    def word(table: bytes, i: int, n: int) -> int:
        return int.from_bytes(table[i * n : (i + 1) * n], "little")

    assert (len(k256), word(k256, 0, 4), word(k256, 63, 4)) == (256, 0x428A2F98, 0xC67178F2)
    assert (len(k512), word(k512, 0, 8), word(k512, 79, 8)) == (
        640,
        0x428A2F98D728AE22,
        0x6C44198C4A475817,
    )
    # SHA-512's K words extend SHA-256's: same primes, 64 bits of fraction.
    assert all(word(k512, i, 8) >> 32 == word(k256, i, 4) for i in range(64))
