# 0013 — Windows CNG algorithm-id literals and CAPI imports (W6)

**Written:** 2026-10-03. **For:** `native/cng_literals.py` and the CAPI entries added to
`native/api_markers.py`. **Extends:** the M6 hook table (`scripts/generate_hooks.py`), which
already generates `CNG_ALGORITHM_IDENTIFIERS` from the same vendored source.

## The problem

A binary that uses Windows CNG names its algorithm as a wide string passed to
`BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, ...)`; the macro expands to `L"AES"`,
stored UTF-16LE in `.rdata`. It links `bcrypt.dll` dynamically, so there is no algorithm code,
no constant table and no symbol naming the algorithm. Measured before this change:
`C:\Windows\System32\certutil.exe` (read in place, not copied) yields **0** algorithm findings;
the only signal was the generic `LINKED_CRYPTO_LIBRARIES` coverage flag.

## Sources, licences read from the vendored files

- **microsoft/windows-rs 0.48.0** `Win32/Security/Cryptography/mod.rs` (already vendored as
  `windows-cng-api`); its `LICENSE-MIT` is now vendored beside it
  (`vendor/windows-cng-api/2026-10-03/LICENSE-MIT`, "MIT License, Copyright (c) Microsoft
  Corporation"). It declares 80 `BCRYPT_*_ALGORITHM: PCWSTR = w!("...")` literals and the
  `link!("bcrypt.dll" ...)`/`link!("advapi32.dll" ...)` import names. The literal values are
  taken from `x1/hooks_generated.py` (generated from this file; CI `generated` step), never typed.
- **Prior art: Mandiant capa rules** (Apache-2.0, `vendor/capa-rules/*/LICENSE.txt`):
  `encrypt-data-using-aes-via-winapi`, `encrypt-or-decrypt-via-wincrypt`,
  `create-new-key-via-cryptacquirecontext` pair an API import with a `CALG_*` instruction
  immediate. capa matches strings and APIs per function; we have no per-function view in the
  N2 tier, so we use a file-level conjunction (below).

## Rule

A CNG identifier is reported only when **both** hold in the same file:
1. the UTF-16LE literal occurs as a whole wide string: preceded by a wide NUL (`00 00`) and
   followed by one (short ids like `"DH"` or `"RC4"` would otherwise match inside any text);
2. the file references a CNG entry point (`BCryptOpenAlgorithmProvider` or
   `NCryptOpenStorageProvider`/`BCryptGenerateKeyPair`), i.e. the literal has a consumer.

Identifiers map to registry names (`ECDSA_P256` -> ECDSA and secp256r1); an identifier with no
registry name (RNG, CAPI_KDF, TLS1_*_KDF, SP800_*, HkdfHashAlgorithm, DUALECRNG, MD2, DESX,
AES-CMAC/GMAC) is not reported rather than invented.

Measured (System32, read-only): certutil.exe 15 literals with all four API families present
(AES, DH, DSA, ECDH, ECDSA + P-256/384/521, MD5, RSA, SHA-1/256/384/512); bcrypt.dll all 39;
notepad.exe 0 literals, 0 CNG imports.

## Not done

- **CAPI `CALG_*` ids.** windows-rs 0.48.0 carries only two `CALG_*` constants
  (`CALG_OID_INFO_*`); the composite ids (`ALG_CLASS | ALG_TYPE | ALG_SID`) are wincrypt.h
  macros that win32metadata omits, so there is no vendored source for them, and composing them
  by hand is typing from memory. They are also 16-bit instruction immediates (capa's
  `number:` feature), which needs the per-function instruction view, not a byte search. CAPI is
  covered as an API-family marker only (`CryptAcquireContextW/A`, `CryptCreateHash`,
  `CryptGenKey`, `CryptImportKey`, `CryptDeriveKey`, `CryptEncrypt`, `CryptDecrypt`).
- Distinguishing which literal is passed to which call (needs data-flow; M6 hooks do it at
  runtime).
