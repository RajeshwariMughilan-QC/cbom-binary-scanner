# Architectural & Design Decisions (DECISIONS.md)

This log records every judgment call made during the implementation of the Cryptography Detection Benchmark to ensure ground truth remains strictly independent of tool outputs and fully reproducible (§2 Rule 1 & §2 Rule 6).

## Decision 1: Vocabulary & Disambiguation Hierarchy
- **Issue**: Tools report cryptography at different abstraction levels (e.g. `AES` vs `AES-256` vs `AES-256-CBC`). Wildcard aliases like `AES/CBC/*` can introduce collisions across different key lengths if placed ambiguously.
- **Decision**: Specific key-size and mode entries (e.g., `AES-128-CBC`, `AES-256-CBC`) carry exact aliases (`aes-128-cbc`, `CALG_AES_128`, `CALG_AES_256`). Generic or unparameterized detections map to their canonical base or family (e.g., `AES` family, `AES-CBC` generic algorithm). No two canonical IDs share an alias.
- **Rationale**: Prevents arbitrary assignment of generic detections to arbitrary specific key sizes, enabling fair hierarchical scoring (family vs algorithm vs parameter level).

## Decision 2: Ground Truth Schema Optionality for Non-Binary Inputs
- **Issue**: Sections 5.10 (Configs), 5.11 (Keys/Certs), and 5.12 (Negatives) include files such as `.cnf`, `.pem`, `.yaml`, and plain text configs which do not have a processor architecture (`arch`) or symbol stripping status (`stripped`).
- **Decision**: The JSON schema allows `arch` and `stripped` to be `null` or omitted for non-compiled / non-binary input types (`config`, `key`, `cert`, `keystore`, `negative`), while requiring them for compiled binaries (`native-elf`, `native-pe`, `native-macho`, etc.).
- **Rationale**: Strictly preserves schema integrity without forcing fictitious architecture tags on text configuration files or PEM certificates.

## Decision 3: Decoy and Negative Input Representation
- **Issue**: How to represent negative inputs and decoys in ground truth.
- **Decision**: Negatives have `findings: []` and populated `must_not_report` containing the decoy algorithm names (e.g., `CRC32`, `Adler-32`, `MD5` when used in cache keys, or string constants mentioning `AES`).
- **Rationale**: Adheres to §7 ("Negatives: `findings: []` plus `must_not_report` for every decoy"). Tools reporting decoys incur a double penalty in decoy hit tracking.

## Decision 4: Family Classification for Extended Stream Ciphers
- **Issue**: Should `XChaCha20` belong to the `ChaCha20` family or its own `XChaCha20` family?
- **Decision**: `XChaCha20` belongs to the `ChaCha20` family in canonical vocabulary, while retaining its unique canonical ID `XChaCha20` with primitive `stream-cipher` and nonce size parameter.
- **Rationale**: Aligns with CycloneDX cryptography-defs and cryptographic literature where XChaCha20 is an extended-nonce variant of the ChaCha20 family.

## Decision 5: Ground Truth Derivation from Source and Recipes Only
- **Issue**: Ensuring ground truth independence (§2 Rule 1).
- **Decision**: All ground truth files are produced alongside the source generator scripts and compilation recipes, explicitly documenting the exact source lines, flags, or commands in the `derivation` and `evidence` fields. No external scanning tool is ever executed to populate ground truth.
- **Rationale**: Guarantees zero contamination of benchmark ground truth by tool heuristics.
