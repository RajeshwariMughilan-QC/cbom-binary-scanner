# Cryptography Detection Benchmark Suite

A reproducible, tool-neutral benchmark that evaluates how effectively cryptography detection tools identify cryptographic algorithms, primitives, keys, certificates, configurations, and binaries across diverse compilers, architectures, languages, and obfuscation levels.

## Repository Architecture

```
crypto-bench/
├── README.md                  # Benchmark instructions and specifications
├── DECISIONS.md               # Architectural and design decision records (§2 Rule 1)
├── Makefile                   # Build, verify, run, score, report make targets (§11)
├── pyproject.toml             # Python build and pytest configuration
├── manifest.json              # Hash, recipe, and licensing manifest for all inputs (§2 Rule 2 & 4)
├── runner.py                  # CLI benchmark orchestrator
├── vocabulary/
│   ├── algorithms.yaml        # Canonical algorithm names, families, and alias definitions (§6)
│   └── categories.yaml        # Tool capability categories (§8.3)
├── ground_truth/
│   ├── schema.json            # Draft 2020-12 JSON Schema specification for ground truth (§7)
│   ├── CHANGELOG.md           # Ground truth modification audit log (§2 Rule 1)
│   ├── public/*.json          # Public benchmark ground truth records
│   └── holdout/*.json         # Held-out evaluation ground truth records (§2 Rule 7)
├── generators/
│   └── generate_all.py        # Independent source, config, and ground-truth generator
├── inputs/                    # Public inputs across languages, formats, and categories
├── holdout/                   # Held-out inputs (20% blind split)
├── adapters/                  # Normalizing tool adapters (§9)
│   ├── base.py                # Abstract Adapter interface and data classes
│   ├── cbom_scan.py           # CycloneDX CBOM format normalizer
│   ├── capa.py                # Mandiant capa normalizer
│   ├── yara_findcrypt.py      # YARA findcrypt rule normalizer
│   └── signsrch.py            # signsrch pattern normalizer
├── scorer/                    # Evaluation, matching, and metric calculations (§8)
│   ├── vocabulary.py          # Vocabulary loading and alias resolution
│   ├── ground_truth.py        # Ground truth record schema validation and loader
│   ├── matcher.py             # 3-level hierarchical matcher (Family, Algorithm, Parameters)
│   ├── metrics.py             # Precision, Recall, F1, Decoy penalty, and Usage accuracy
│   └── report.py              # HTML and Markdown report generator (§10)
├── results/                   # Raw outputs and evaluation run logs
├── report/                    # Generated summary.md and index.html reports
└── tests/                     # Meta-verification pytest test suite
```

## Quick Start

### 1. Run the Test Suite
The complete test suite verifies vocabulary integrity, schema adherence, hierarchical matching, metrics accuracy, tool adapters, and rule compliance:

```powershell
python -m pytest crypto-bench/tests -v
```

To run with coverage analysis:
```powershell
python -m pytest crypto-bench/tests --cov=crypto-bench/scorer --cov=crypto-bench/adapters --cov-report=term-missing
```

### 2. Generate and Verify Inputs
Generate all benchmark inputs and verify bit-for-bit SHA-256 hashes against `manifest.json`:

```powershell
python crypto-bench/runner.py build
python crypto-bench/runner.py verify
```

### 3. Run Benchmark Tools & Generate Report
Execute adapters and score findings:

```powershell
python crypto-bench/runner.py report
```
Reports are generated in:
- Markdown summary: `report/summary.md`
- Interactive HTML: `report/index.html`

## Benchmark Rules Adherence

1. **Ground truth comes from source, never tool output (§2 Rule 1):** All ground truth files are produced directly from generator source templates and compilation recipes. Every entry contains a non-empty `evidence` and `derivation` field.
2. **Recorded SHA-256 and recipes (§2 Rule 2 & 4):** All inputs are cataloged in `manifest.json` with SHA-256 hashes, build recipes, and license records.
3. **Mandatory Negatives & Decoys (§2 Rule 5):** The suite contains >15% negative inputs (e.g. CRC32 tables, Adler-32, logging string constants, decoy function names) to penalize false positives and decoy triggers.
4. **Blind Split (§2 Rule 7):** Exactly 20% of inputs are held out in `holdout/` to assess model and tool generalizability.
5. **Hierarchical Scoring (§8.1):** Evaluations measure precision, recall, and F1 at three granularities:
   - **Level 1: Family** (e.g. `AES`, `RSA`, `SHA-2`)
   - **Level 2: Algorithm** (e.g. `AES-256`, `RSA-2048`, `SHA-256`)
   - **Level 3: Parameters** (e.g. `AES-256-GCM`, `key_bits`, `mode`)
