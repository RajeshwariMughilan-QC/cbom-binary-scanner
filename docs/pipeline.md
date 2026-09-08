# The pipeline (gap-closure Step 6) — `cbom_binary_scanner.scan()`

The package's first and only public entry point, promised since Phase 0's integration
contract and finally backed by something real. Source: `_internal/pipeline.py`,
`_internal/result.py`, `cbom_binary_scanner/__init__.py`.

## What it ties together

Every module below was built and unit-tested in isolation across Phases 0-4 and
gap-closure Steps 1-5; `scan_artifact()` is the first place they run together:

```
extract_recursive (M0)  ->  route (M1)  ->  per NATIVE-routed file:
    protector check  -> ANALYSIS_BLOCKED, stop
    packer check     -> unpack, recurse on the unpacked bytes
    else             -> N2 metadata + N3 constants + N3b bignum + OID scan, merged
per MANAGED_JVM/MANAGED_DOTNET-routed file:
    crypto call-site resolution + reflection + native-delegation detection (Phase 5)
per MANAGED_DEX-routed file (gap-closure Phase 1):
    androguard-backed Dalvik factory resolution + reflection + native delegation,
    or ANDROID_LIB_MISSING when the optional `android` extra isn't installed
```

Deduplication (`DedupCache`, Phase 2 — built but unwired until this step) runs before
analysis: a file whose content hash was already seen is recorded in `files_skipped` and
never re-analyzed.

## Coverage flags by decision path

| Path | Flag(s) |
|---|---|
| File not recognized by any router branch | `UNRECOGNIZED_FORMAT` (from `route()` itself) |
| VM protector detected | `ANALYSIS_BLOCKED` — N2/N3/N3b/OID never run for that file |
| Packer detected, `upx` unavailable | `PACKER` + `PACKER_UNPACK_TOOL_MISSING` |
| Packer detected, unpack fails | `PACKER` + `EXTRACT_ERROR` |
| Packer detected, unpack succeeds | `PACKER` + the *unpacked* bytes' own findings, under an extended containment chain (`...!/upx-unpacked`) |
| JVM file, nothing resolved | `MANAGED_NO_CRYPTO_RESOLVED` / `UNRESOLVED_CRYPTO_CALLS` / `MANAGED_CLASS_PARSE_FAILED` |
| JVM native delegation found | `NATIVE_DELEGATION_RESOLVED` (sibling `.so` matched) or `NATIVE_DELEGATION_LIBRARY_NOT_FOUND` |
| .NET file | `DOTNET_PROVIDED_CATALOG` / `DOTNET_NAME_DRIVEN_CRYPTO` / `UNRESOLVED_CRYPTO_CALLS` |
| Native file, nothing found | `NATIVE_PRESENCE` + `NATIVE_USAGE_NOT_ANALYZED` + `NATIVE_NO_CRYPTO_RESOLVED` |
| Duplicate file content | recorded in `ScanResult.files_skipped`, not re-scanned |

Unpack recursion is bounded (`_MAX_UNPACK_DEPTH = 4`) — a packed-inside-packed-inside-packed
chain deeper than that is a real anomaly, flagged `TRUNCATED` rather than recursing
indefinitely.

## Promoting raw hits into evidence

`scan_constants`/`scan_bignum_constants`/`scan_oids` (N3/N3b/OID) return their own small hit
dataclasses (`ConstantHit`/`BignumHit`/`OidHit`), not `EvidenceRecord`s directly — this was
true before the pipeline existed and stays true (those modules are usable standalone). The
pipeline is where each gets promoted into a proper `EvidenceRecord` via
`build_algorithm_evidence`, at the `N3_CONSTANTS`/`N3B_BIGNUM`/`N2_METADATA` confidence
tiers respectively (OID scanning is classified under `N2_METADATA` — see
`oid_scanner.py`'s own docstring on why it's "N2-adjacent").

## A real bug this step caught

Building the end-to-end test against a real corpus artifact (`libsodium.a`) surfaced a
routing gap that no isolated unit test had: **a `.a` static library archive has no magic
bytes matching ELF/PE/Mach-O or any archive format the router recognized** — `ar` format
starts with `!<arch>\n`, which matched nothing, so a raw `.a` file silently routed to
`UNRECOGNIZED_FORMAT` and the entire native pipeline (already proven correct in Phase 3/4
against these exact bytes, called directly) never ran. Fixed by adding an explicit `ar`
magic-byte branch to `dispatch/router.py`, routing to `NATIVE` — real static libraries are
exactly what the byte-scanning native tiers (hardware instructions, constants, bignums,
OIDs) already handle correctly; they just weren't being reached.

## What's still explicitly out of scope

Same list as the gap-closure plan: ISO/RPM/.deb/container-image-layer extraction,
PyArmor/MPRESS, the CycloneDX registry, ML-KEM/ML-DSA zeta tables, and secp384r1's `b`.
Mach-O linked-library/imported-symbol extraction (`native/macho.py`, via LIEF) closed in
gap-closure Phase 2 — hardware-instruction and API-marker evidence (N2) already ran against
Mach-O bytes before that, since both are format-agnostic.
