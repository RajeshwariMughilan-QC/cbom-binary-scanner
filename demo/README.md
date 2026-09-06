# Demo driver

`cbom_demo.py` is a console front-end over the public `cbom_binary_scanner.scan()` /
`emit_cbom()` API — for demos, walkthroughs and screenshots. It is **not** part of the
shipped package and adds no dependencies.

Run everything from the repo root, with the venv Python:

```
.venv\Scripts\python.exe demo\cbom_demo.py <command> [artifact]
```

## Screenshot set

| # | Command | Shows |
|---|---------|-------|
| 1 | `scan corpus\build\openssl\gcc-O2\libcrypto.a` | Scan summary + evidence-per-producer-tier histogram + full crypto asset inventory + declared coverage limits |
| 2 | `risk corpus\build\openssl\gcc-O2\libcrypto.a` | Post-quantum risk buckets, per-algorithm FIPS 203/204 migration targets, harvest-now-decrypt-later flags |
| 3 | `cbom corpus\build\openssl\gcc-O2\libcrypto.a` | CycloneDX 1.6 + 1.7 + internal IR written to `demo/out/`, with a live CycloneDX 1.7 excerpt |
| 4 | `matrix` | Cross-library detection matrix over the whole compiled corpus (static `.a`, ELF `.so`, JVM `.jar`) |
| 5 | `evidence corpus\build\gnutls\system-package\libgnutls.so.30.42.0` | Raw evidence records with per-record detection method (`hardware-instruction:aes-ni`, `bignum:p:big_endian`, `api-symbol:X25519`, `yara:initial_hash`, …) |
| 6 | `.venv\Scripts\python.exe -m pytest -q` | 918 tests, 92% branch coverage against the 90% gate |

Command 4 takes ~80 s (the JVM jar walks 2,926 classes); the rest are sub-second to a
few seconds each.

Set the terminal to at least 100 columns and a dark theme before capturing — the output
is colour-coded by quantum risk (red = quantum-broken, yellow = classically weak,
cyan = Grover-weakened, green = PQC-ready).
