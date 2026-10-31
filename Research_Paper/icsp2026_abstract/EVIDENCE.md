# What we tested the Go scanner on, and where the abstract's numbers come from

Companion to the ICSP 2026 abstract *From Symbols to Key Sizes: Cryptographic Bills of Materials
from Stripped Go Binaries*. Every number in the abstract and its Table 1 is traced here to the
binaries it was measured on and the script or file that produced it. Measurements were taken
2026-10-28 to 2026-10-30 on the `crypto-bench-suite` branch.

## Summary

| # | Binary set | Binaries | What it measures | Numbers it gives the abstract |
|---|---|--:|---|---|
| 1 | Real-world Go programs | 28 (19 programs) | Identification on software people actually ship | 8–65 algorithms per binary, median 41.5, 76 distinct; unknown crypto packages 169 → 2 |
| 2 | Parameter ground-truth study | 32 | Call-site parameter recovery (`--ghidra`) against known answers | 230/264 exact (87%), 0 wrong, ARM64 85%, run-time values 24/24 |
| 3 | Go toolchain corpus | 22 | Package-table completeness across Go 1.15–1.27 | "every crypto package of Go 1.15–1.27 mapped or declared" |
| 4 | Binary Scan Testbed | 240 | Planted-crypto cases (single ops, libraries, decoys, unused code) | part of "0 unknown packages on 294 corpus binaries" |
| 5 | Obfuscation and cgo builds | 6 | `garble`-obfuscated and Go+OpenSSL (cgo) binaries | garble 14/32 (8 before fix), `-literals` 10/32 (4); cgo both sides found |
| 6 | Engine comparison (Ghidra vs Joern) | 145 inputs | Which engine recovers parameters better | 87% vs 84% on stripped native; Joern missed 14 crypto packages vs our 1 |

Sets 2 + 3 + 4 together are the **294 corpus binaries** quoted in Table 1 (32 + 22 + 240).

---

## 1. Real-world Go programs: 28 binaries from 19 programs

Official Linux x86-64 release binaries, downloaded from each project's release page on
2026-10-29 (the URLs are in `evidence/realgo/urls.txt` and `evidence/realgo/download_urls.txt`). Helm, Terraform, Tailscale and kubectl
came from their own download hosts (`get.helm.sh`, `releases.hashicorp.com`, `pkgs.tailscale.com`,
`dl.k8s.io`). The binaries were only read by the scanner, never executed.

| Program | Version | Binary | Built with | Size | Algorithms found | Third-party crypto packages |
|---|---|---|---|--:|--:|--:|
| age | v1.3.2 | `age` | go1.27.0 | 7 MB | 39 | 5 |
| age | v1.3.2 | `age-inspect` | go1.27.0 | 5 MB | 8 | 0 |
| age | v1.3.2 | `age-keygen` | go1.27.0 | 4 MB | 22 | 4 |
| age | v1.3.2 | `age-plugin-batchpass` | go1.27.0 | 4 MB | 25 | 3 |
| age | v1.3.2 | `age-plugin-pq` | go1.27.0 | 4 MB | 24 | 4 |
| age | v1.3.2 | `age-plugin-tag` | go1.27.0 | 4 MB | 24 | 4 |
| age | v1.3.2 | `age-plugin-tagpq` | go1.27.0 | 4 MB | 24 | 4 |
| Caddy | v2.11.7 | `caddy` | go1.26.8 | 52 MB | 54 | 24 |
| cloudflared | 2026.10.6 | `cloudflared` | go1.27.3 | 40 MB | 44 | 2 |
| cosign (Sigstore) | v3.1.4 | `cosign` | go1.27.3 | 146 MB | 61 | 45 |
| etcd | v3.7.3 | `etcd` | go1.26.10 | 25 MB | 37 | 1 |
| etcd | v3.7.3 | `etcdctl` | go1.26.10 | 17 MB | 34 | 0 |
| etcd | v3.7.3 | `etcdutl` | go1.26.10 | 17 MB | 31 | 1 |
| GitHub CLI | v2.103.3 | `gh` | go1.27.3 | 41 MB | 47 | 5 |
| Helm | v4.3.1 | `helm` | go1.27.2 | 66 MB | 52 | 20 |
| Hugo | v0.169.0 | `hugo` | go1.27.3 | 61 MB | 38 | 2 |
| k9s | v0.51.0 | `k9s` | go1.26.1 | 132 MB | 55 | 27 |
| kubectl | v1.37.2 | `kubectl` | go1.26.10 | 62 MB | 34 | 0 |
| lazygit | v0.66.2 | `lazygit` | go1.26.9 | 21 MB | 34 | 0 |
| MinIO client | 2025-08-13 | `mc` | go1.24.6 | 31 MB | 42 | 9 |
| rclone | v1.75.2 | `rclone` | go1.26.9 | 86 MB | 65 | 38 |
| restic | v0.19.1 | `restic` | go1.26.4 | 31 MB | 46 | 6 |
| step CLI (Smallstep) | v0.31.0 | `step` | go1.27.1 | 44 MB | 54 | 21 |
| Syncthing | v2.1.7 | `syncthing` | go1.27.3 | 34 MB | 41 | 0 |
| Tailscale | v1.104.4 | `tailscale` | go1.27.3 | 34 MB | 44 | 4 |
| Tailscale | v1.104.4 | `tailscaled` | go1.27.3 | 44 MB | 45 | 2 |
| Terraform | v1.17.1 | `terraform` | go1.26.10 | 129 MB | 58 | 31 |
| Traefik | v3.7.16 | `traefik` | go1.26.10 | 185 MB | 51 | 18 |

- **Algorithms found:** distinct algorithm names the name lane reports per binary. Minimum 8 (`age-inspect`), maximum 65 (`rclone`), median 41.5; **76 distinct** across all 28.
- **Third-party crypto packages:** packages outside the standard library and `golang.org/x/crypto` that we identified (88 distinct across all binaries).
- **Unknown crypto packages, 169 → 2:** the first scan flagged 169 packages that looked like crypto but matched no rule, in 24 of the 28 binaries. We then added rules for the real libraries and excluded noise:
  - **Libraries given rules:** JOSE/JWT, PKCS #7/#8/#12, Kerberos, NTLM, HPKE, AWS SigV4a, minisign and others.
  - **Noise excluded:** owner names such as `x448/float16`, each program's own packages, and libraries' internal plumbing.
  - **Result:** 2 packages remain flagged, both in `rclone`: the Filen and Internxt client-side encryption layers. They are custom encryption and are correctly reported as "crypto present, algorithm unknown".
- **Legacy algorithms this surfaced:** MD4 (Azure NTLM), RC4-HMAC (Kerberos `rfc4757`), RC2 (`go-pkcs12`).
- **Time:** at most 13.5 s per binary for the name lane (Traefik, 185 MB).

Scripts: `evidence/realgo/fetch.py` (release lookup), `evidence/realgo/ident.py`
(per-binary identification, writes `ident.json` for the first pass and `ident2.json` after the
fixes).

## 2. Parameter ground-truth study: 32 binaries

`crypto-bench/studies/goparams/`. There are four small Go programs whose parameters are fixed in
their source, so the right answer is known for every call. Each program is built for 2 Go
releases × 4 targets = 8 binaries.

| Program | What it exercises | Expected values per binary |
|---|---|--:|
| `p01_constants` | Parameters passed as constants: RSA-3072, RSA-PSS + SHA-256, ECDSA P-384, X25519, AES-256-GCM, PBKDF2 (600 000 iterations, SHA-256), a `tls.Config` literal (TLS 1.3, X25519MLKEM768 + P-256) | 13 |
| `p02_value_shapes` | Values reaching the call in other shapes: through a helper's argument, a function value, an interface value, a method receiver. Also APIs PQCA has no rule for: SHA-384 via `crypto.Hash`, SHA3-256, SHA-512/256, ECDSA sign hash, multi-prime RSA-4096, ML-KEM-768 | 13 |
| `p03_tls` | A TLS server configured the common way: certificate from files, a cipher-suite list, minimum TLS 1.2, no `CurvePreferences`, so the Go release's default groups apply | 4 |
| `p04_runtime` | Parameters decided at run time. A correct result names the API and invents no value | 3 |

**Build matrix:** {go1.24.6, go1.25.3} × {linux-amd64, linux-amd64 stripped, linux-arm64,
windows-amd64 `.exe`} = 8 builds per program, 32 binaries, 33 × 8 = **264 expected values**.

| Slice | Expected | Exact | Found, not exact (candidates) | Wrong | Missed |
|---|--:|--:|--:|--:|--:|
| **All** | 264 | **230 (87%)** | 8 (3%) | **0** | 26 (10%) |
| `p01_constants` | 104 | 88 (85%) | 0 | 0 | 16 |
| `p02_value_shapes` | 104 | 88 (85%) | 8 | 0 | 8 |
| `p03_tls` | 32 | 30 (94%) | 0 | 0 | 2 |
| `p04_runtime` | 24 | 24 (100%) | 0 | 0 | 0 |
| go1.24.6 / go1.25.3 | 132 each | 115 (87%) each | 4 | 0 | 13 |
| linux-amd64 | 66 | 58 (88%) | 2 | 0 | 6 |
| linux-amd64 stripped | 66 | 58 (88%) | 2 | 0 | 6 |
| linux-arm64 | 66 | 56 (85%) | 2 | 0 | 8 |
| windows-amd64 | 66 | 58 (88%) | 2 | 0 | 6 |

The 26 misses have three known causes:
- a `tls.Config` that stays on the stack;
- `ecdsa.(*PrivateKey).Sign`, which has no function signature in Ghidra;
- one ARM64 store pattern.

The 8 candidate sets are OAEP's hash, where an inlined `sha256.New()` leaves {SHA-224, SHA-256}.
Ghidra took 69–454 s per binary, 89 min in all.

**Source:** `crypto-bench/studies/goparams/out/score.md` (and `score_detail.csv`). To reproduce:
`build.sh` (WSL), `run.py`, `score.py`; see that folder's `README.md`.

## 3. Go toolchain corpus: 22 binaries

`corpus/build/go/`: Go's own `go` and `gofmt` binaries from 11 releases (go1.15.15, 1.16, 1.17.13,
1.18.10, 1.19.13, 1.21.13, 1.23.4, 1.24.13, 1.25.14, 1.26.10, 1.27.3). Each release links a
different set of standard-library crypto packages, including go1.24's move into
`crypto/internal/fips140/*`.

**Used for:** the completeness test. `tests/_internal/native/test_go_pclntab_corpus.py` fails if any
crypto package in these binaries is neither mapped to an algorithm nor declared as naming none.
This test is behind the abstract's claim about Go 1.15–1.27.

## 4. Binary Scan Testbed: 240 binaries

`C:\Users\rajes\Downloads\Binary_Scan_Testbed\Binary_Scan_Testbed\bin`. These are Go programs
(go1.24.1) with planted, self-checking cryptography, each built `plain` and `stripped`. The ground
truth is in `TRUTH.csv` and `CATALOG.md`.

| Group | What it contains | Binaries |
|---|---|--:|
| A1 | One operation, Go standard library (MD5, SHA-1, ..., AES-256-GCM, RSA-4096 OAEP, ...) | 62 |
| A2 | One operation, `golang.org/x/crypto` | 30 |
| A3 | One operation, Cloudflare CIRCL (post-quantum) | 34 |
| A4 | One operation, other libraries (including cgo: liboqs, OpenSSL) | 24 |
| B | Several operations in one program (hybrid ML-KEM, X-Wing, HPKE, PGP, JWT, SSH, TLS 1.3, a password vault, ...) | 40 |
| C | Decoys: no real crypto, so any finding is a false positive | 20 |
| D | Crypto linked but unused, or chosen at run time | 16 |
| E | Embedded key material only | 12 |
| `cryptoplant` | One program with six planted functions (RSA, ECDSA, X25519, ML-KEM, AES unused, SHA-1) | 2 |

**What we used it for so far:**
- The safety net: 0 unknown crypto packages flagged.
- Spot checks, such as `a1_023_rsa4096_oaep_enc` with and without `--ghidra`.

**Not done yet:** scoring the scanner with the testbed's own `tools/score.py`. That would give
recall, parameter accuracy and false-positive rates (group C) on 240 more binaries. The abstract
does not claim testbed scores.

## 5. Obfuscation and cgo builds: 6 binaries

Built in WSL on 2026-10-29. Test-program source: `p01_constants` from set 2. cgo source:
`evidence/cgo_garble/cgo_main.go`.

| Binary | How built | Result |
|---|---|---|
| `p01_plain` | `go build`, Go 1.25.3 | 32 algorithms (the baseline) |
| `p01_garble` | `garble build` (garble v0.15.0): every name scrambled | **14 of 32** found (8 before the full-code decoding fix) |
| `p01_garble_literals_tiny` | `garble -literals -tiny build`: strings and literals hidden too | **10 of 32** (4 before the fix) |
| `cgo_openssl` | Go program calling OpenSSL (AES-256-GCM, RSA-3072 keygen) through cgo, dynamic | Go side (SHA-256) and C side (AES-256-GCM, RSA) both found |
| `cgo_openssl_stripped` | same, `-ldflags "-s -w"` | same as above |
| `cgo_openssl_static` | same, OpenSSL statically linked | ~150 algorithms reported as linked, because OpenSSL's default provider links all of them; narrowing to the 2 actually called is future C work |

- **What garble removes:** RSA, ECDSA, Ed25519, HMAC, HKDF, PBKDF2, TLS, X.509 and SHA-3 have no distinctive constants and are lost. The scanner reports the gap (`goBuildInfoStripped`).
- **What still survives:** AES, SHA-1/2, MD5, ChaCha, ML-KEM and the NIST curves.
- **Inferred, not measured:** "call sites under garble ✗" in Figure 1 follows from the rules being keyed on symbol names.

## 6. Engine comparison: Ghidra vs Joern

`crypto-bench/studies/params/`: 145 inputs with 311 expected call sites. That's 7 C crypto
libraries (OpenSSL 3.5.0 and 1.1.1w, LibreSSL, mbed TLS, wolfSSL, LibTomCrypt, Nettle) at `-O0` and
`-O2`, dynamic unstripped, dynamic stripped and static stripped, plus 20 JVM, 20 Android and 19
.NET inputs.

| Kind | Sites | Ghidra found / exact | Joern found / exact |
|---|--:|---|---|
| Native, dynamic, unstripped | 101 | 96% / 96% | 94% / 94% |
| Native, dynamic, stripped | 69 | **87%** / 70% | **84%** / 67% |
| Native, static, stripped | 20 | 0% / 0% | 5% / 0% (3 of 7 failed) |
| JVM | 60 | 100% / 100% | 100% / 100% |
| Android | 38 | 89% / 89% | 100% / 89% |
| .NET | 23 | 0% | unsupported |

The abstract's "87% vs. 84%" is the dynamic-stripped native row. **Source:**
`crypto-bench/studies/params/out/score.md`, summarised in that folder's `README.md`.

**"Joern missed 14 crypto packages and we missed 1"** comes from a separate reachability check on
one Go program. The truth was the crypto packages that actually executed, taken from Go's coverage
profile. Each tool's call graph from `main` was compared against that.
- **Where it lives:** `evidence/joern_reachability/` (`reach.sc`, `score.py`, `p4_amd64.txt`).

## 7. Rule-set numbers

| Number | Meaning | Source |
|---|---|---|
| 278 package + 54 function entries | Go import paths and function names mapped to algorithms (44 standard library, 35 `x/crypto`, 199 third-party from 48 repositories) | `src/cbom_binary_scanner/_internal/native/go_pclntab.py` (`_PACKAGES`, `_FUNCTIONS`) |
| 84 "names no algorithm" entries | Crypto packages declared on purpose to name nothing (`crypto/subtle`, internal plumbing) | same file, `_NAMES_NO_ALGORITHM` |
| 120 parameter rules | 98 generated from PQCA sonar-cryptography at commit `bee9964` (Apache-2.0), plus 22 of ours | `params/go_rules_pqca.toml`, `params/go_rules.toml` |
| 113 of 167 (68%) | Go crypto APIs that choose an algorithm or parameter and have a rule (accessors such as `.Equal` and `.Bytes` excluded) | `evidence/apicov.py` against `vendor/go-crypto-api/2026-10-29/api` |

The main gaps in rule coverage are `crypto/x509` parsing (the algorithm comes from the certificate
at run time), QUIC and TLS session tickets.

## 8. Corrections to apply in the abstract (Overleaf)

1. **Table 1, "Parameters" row: the build matrix is wrong.** It says
   `go1.24/1.25 × amd64/arm64 × stripped/not`. The real matrix is 2 releases × 4 targets
   (Linux amd64, Linux amd64 stripped, Linux arm64, Windows amd64). There is no stripped ARM64
   build, and the Windows builds were not mentioned. Suggested text:
   `264 expected values, 32 binaries (go1.24/1.25 $\times$ linux-amd64, its stripped twin,
   linux-arm64, windows-amd64)`.
2. **Table 1 caption** says "Linux, amd64 unless noted". With the Windows builds in the parameter
   study, change it to "Measured results." or "amd64 unless noted".
3. **"Joern missed 14 ..."**: script and outputs are in `evidence/joern_reachability/` (section 6).

## 9. Reproducing

| Set | Command (PowerShell, repository root unless noted) |
|---|---|
| 1 | `python Research_Paper/icsp2026_abstract/evidence/realgo/ident.py <bin_dir> <out.json>`, run from the repository root |
| 2 | In `crypto-bench/studies/goparams/`: WSL `build.sh`, then `run.py`, then `score.py` |
| 3 | `pytest tests/_internal/native/test_go_pclntab_corpus.py` |
| 4 | `cbom-scan <testbed>\bin\<case> --format internal`; scoring: testbed `tools/score.py` (not run yet) |
| 5 | `evidence/cgo_garble/build_cgo.sh`, `build_garble2.sh` (WSL), then `cbom-scan` on `out/` |
| 6 | In `crypto-bench/studies/params/`: `run_all.py`, then `score.py` |

The scripts and small result files referenced above are in `evidence/` next to this file;
the downloaded binaries and Ghidra outputs are not committed (they are large and re-creatable).
