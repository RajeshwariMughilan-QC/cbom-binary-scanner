# Where each number on the slides comes from

| Slide | Number | Source |
|---|---|---|
| 1, 2 | call sites 0x4d03f0 … 0x4d0580 and their values (RSA 3072, RSA-PSS SHA-256, ECDSA P-384, X25519, AES 32-byte key + GCM, PBKDF2 SHA-256 600 000) | real deep-scan output `crypto-bench/studies/goparams/out/findings/p01_constants__go1.24.6__linux-amd64-stripped.json` |
| 3 | 4.21 MB → 2.80 MB; .text 1 239 633 B, .gopclntab 883 712 B (32% of stripped), .rodata 507 905 B, symbols 228 736 B, DWARF 1 181 921 B, .go.buildinfo 320 B | ELF section headers of `goparams/out/bin/p01_constants__go1.24.6__linux-amd64` and `-stripped` |
| 7 | 34 entries, lane dots and Sources text per algorithm (e.g. SHA-256: `crypto/sha256` names, K table, `sha256-round-constants:64/64` in `.text`); usage and confidence (SHA-256, AES very high; RSA, ECDSA high; ML-KEM, MD5 medium); 7 algorithms called | `cbom-scan <p01 stripped> --format internal --ghidra` (Ghidra 12.1.4, 2026-11-25, 147 s); confidence rule in `src/cbom_binary_scanner/_internal/confidence.py` (`_USAGE_TABLE`) |
| 8 | `mov rax,[0x6aae90]` / `mov rbx,[0x6aae98]` / `mov ecx,0xc00` / `call 0x4bffe0` at 0x4d03dd–0x4d03f0; 0x4bffe0 = `crypto/rsa.GenerateKey`, 0x4d03c0 = `main.main`; fact `args: [[], [{"int": 3072}]]`; rule `pqca.go.rsa.generate_key` arg 2 → key_size bits; SignPSS @ 0x4d0480 with `crypto.Hash` 5 | Capstone disassembly of the stripped p01 binary; names from the unstripped twin's `.symtab` (its data is laid out 0x20 lower: `crypto/rand.Reader` at 0x6aae70); findings file above; `params/go_rules_pqca.toml`, `params/go_rules.toml`. Step 3's P-code is simplified |
| 3, 12 | 28 binaries, 19 programs, go1.24–1.27; per toolchain go1.24: 1, go1.26: 11, go1.27: 16 | `EVIDENCE.md` §1 table |
| 6 | 278 packages, 54 functions, 48 third-party repos, Go 1.15–1.27, 32 KiB windows | abstract `main.tex` §2; `EVIDENCE.md` §7 |
| 8 | 69–454 s per binary | `EVIDENCE.md` §2 |
| 9 | 120 rules = 98 PQCA + 22 ours; 68% API coverage | abstract §3; `EVIDENCE.md` §7 |
| 10 | 230/264 exact, 8 candidates, 26 missed, 0 wrong; per program 88/0/16, 88/8/8, 30/0/2, 24/0/0 | `EVIDENCE.md` §2 table |
| 11 left | 88 / 88 / 85 / 88 % per target | `EVIDENCE.md` §2 table |
| 11 right | 610 Go inputs; algorithm recall 82% stripped (320), 80% unstripped (288); go1.15 81, go1.18 82, go1.21 81, go1.23 81, go1.26 85 | `crypto-bench/report/run_20261120_093000_final/per_input.jsonl`, bin-analyzer rows with `type == "go"`, summed `alg` = [tp, fp, fn], recall = tp/(tp+fn). Precision on the same slice is 0.29 (not shown; see the slide 11 notes) |
| 12 | 20 embed Go TLS, 19 offer X25519MLKEM768, 1 disables (mc, `tlsmlkem=0`); median 41.5, 76 distinct | abstract Table 1 and text. **Open:** `evidence/realgo/ident2.json` lists `tls` for 21 binaries (all except the 7 `age` tools); the 20/8 split is not traced in `EVIDENCE.md` |
| 13 | 169 → 2 (24 of 28 binaries), 199 third-party packages from 48 repositories, MD4/RC4-HMAC/RC2, garble 14/32 (10), ≤13.5 s | `EVIDENCE.md` §1, §5, §7 |
| 4 | Method column: how each tool works | each tool's own documentation; capa and Gröbert et al. share one row as in the abstract |

## Rebuild

```
NODE_PATH=<folder containing pptxgenjs> PPTX_SKILL=<pptx skill folder> node build_deck.js
python dedupe_media.py ICSP2026_Finding_What_to_Migrate.pptx
powershell -ExecutionPolicy Bypass -File export_pdf.ps1
```
Slide 5 is a draw.io image of the earlier slide-5 layout, with lane 5 (aggressive mode, `--ghidra`) highlighted: `python make_arch_drawio.py assets/fig_arch_slide5.drawio`, then `"C:\Program Files\draw.io\draw.io.exe" -x -f pdf --crop -b 10 -o arch.pdf assets/fig_arch_slide5.drawio` and `pdftoppm -r 400 -png -singlefile arch.pdf assets/fig_arch_slide5` (direct PNG export clips the right side on this machine). The abstract's figure stays in `assets/fig_lanes.drawio` / `fig_lanes_arch.png`, unused by the deck. Slide 8 is drawn natively (one RSA key, step by step). Header band, logos and footer are ordinary shapes on each slide, not on the layout. Icons are Font Awesome (react-icons) inserted as SVG, so PowerPoint can recolour them or convert them to shapes. The only raster images are the two logos.

Slides 1 and 3 follow the versions saved in PowerPoint on 2026-11-24 (reference title slide and binary diagram); takeaway bars on slides 10 and 13 and the source line on slide 12 were removed there and stay removed. The 2026-11-25 PowerPoint save also removed the bottom lines of slides 5, 7, 10, 11, 12 and the old backup slide 17; the generator follows that. Slide 17 is now a backup copy of the earlier six-step deep-scan overview (the slide 8 saved on 2026-11-25 at 13:06, including the shortened labels from that save), restored at the user's request. Its addresses (0x9f3a20, 0x4d2e40) are illustrative, not from p01; slide 8 has the real ones.
