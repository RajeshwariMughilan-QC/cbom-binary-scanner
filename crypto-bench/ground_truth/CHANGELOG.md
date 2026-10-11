# Ground-truth changelog

Rule (spec 2.1): ground truth is derived from source, build recipes, a library's own self-listing, generating commands and config text -
never from a detection tool.  If a tool reports something real that ground truth lacks, a human verifies it in the source and the change is
logged here with the reason.  Entries are append-only.

| date | scope | change | reason |
|---|---|---|---|
| 2026-10-06 | all | Initial generation of the rebuilt benchmark; the 52-input skeleton (source snippets, placeholder certificates) it replaces was discarded. | audit findings 1-3 |
| 2026-10-06 | libgcrypt, nettle, wolfSSL, mbed TLS, Botan, Crypto++, LibTomCrypt, libsodium, Monocypher, BearSSL, liboqs library listings | Library self-listings are spelled into the benchmark vocabulary by `generators/native/libnames.py`; items without a vocabulary equivalent stay unscored. | listing items were macro or object-file names, not algorithm names |
| 2026-10-06 | static-program `also_present` | The matcher treats a curve or the Keccak permutation as neutral when the library lists an EC algorithm / SHA-3 in `also_present`. | components of algorithms the library contains (scorer rule, not a ground-truth edit) |

No entry exists for a correction prompted by a tool result: none has been made so far.
| 2026-10-11 | scorer (not ground truth) | `also_present` now also neutralises a family-level report ("Camellia", "ML-KEM") when the library lists any member of that family. | smoke run showed generic family names from static-library programs counted as false positives although the library contains the family; no ground-truth entry changed |
| 2026-10-11 | adapters | CryptoAnalysis rules are read from the release zip (it found 0 rules from the directory); CryptoGuard and cve-bin-tool are reported unavailable with reasons (CryptoGuard NPE on every jar; cve-bin-tool EmptyCache). | smoke-run errors were adapter/environment problems, not input problems |
