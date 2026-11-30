# crypto-bench - a tool-neutral benchmark for cryptography detection

Compares two scanners on cryptography in compiled software, packages, keys and configuration, scoring each only on the categories
it claims: **bin-analyzer** (our scanner, run through the `qdrishti/bin-analyzer` image exactly as QDrishti runs it) and
**qdrishti-binary** (QDrishti's own `binary-scan`).  What is covered and what to add: [GAPS.md](GAPS.md).  Specification: `../../crypto-detection-benchmark-spec.md` (outside the repo).  Every judgement call is in
[DECISIONS.md](DECISIONS.md).

**No ground truth was created from a detection tool's output.**  Expected findings come from generated source, build recipes, a
library's own build-time self-listing, the command that created a key/certificate, or the text of a configuration (plus documented
server defaults, cited per finding).  `tests/test_ground_truth.py` enforces that no derivation or evidence cites a tool.  There is one
answer key (`ground_truth/public`, `ground_truth/holdout`); a correction is made in place, by rule (DECISIONS D17).

## Quick start

```
python -m venv .venv && .venv/bin/pip install pyyaml jsonschema pytest psutil yara-python   # Python 3.11+
make build            # inputs + ground truth + manifest.json   (LIBS=1 also builds third-party libraries from source: hours)
make verify           # manifest integrity, then rebuild into build/verify and compare sha256
make run TOOLS=all    # both scanners (bin-analyzer starts its container if Docker is running)
make score report     # report/summary.md and report/index.html
make csv              # per-input CSVs for both scanners (results/<run>/csv/)
python scan_folder.py <folder>   # any folder: <file>_ours.csv + <file>_qd.csv per file, in <folder>_scan_csv/ (same structure)
make test
```

Linux-side generation (compilers, cross toolchains, Go, Rust, mingw-w64, squashfs, upx) runs in WSL Ubuntu 24.04 or any Linux;
`generators/build_all.py` dispatches each step to the right environment (`generators/steps.txt` lists the extra steps).
bin-analyzer needs Docker and the image (`docker build -t qdrishti/bin-analyzer:0.1.0 <QuantShield>/scanners/bin-analyzer`);
qdrishti-binary needs a QuantShield-Code-Scanner checkout (`QDRISHTI_REPO`, default `E:/QClairVoyance/QuantShield-Code-Scanner`).
Versions are recorded in every result's `meta.json`.  Adapters report honestly when a scanner cannot run (`make status`).

## How to run the benchmark

One command does everything (preflight, incremental build, resumable parallel runs of every available tool, scoring, report):

```
python runner.py benchmark                       # or: make benchmark   /   .enchmark.ps1   (Windows)
python runner.py benchmark --sample 300 --label smoke          # fast stratified smoke subset (deterministic)
python runner.py benchmark --tools bin-analyzer --splits public --categories native-constants,certs
python runner.py benchmark --layers L7 --label realworld       # one layer only (L1 ... L7)
python runner.py benchmark --ghidra off --label no-ghidra      # bin-analyzer without Ghidra (no native / Go call-site parameters)
python runner.py benchmark --containers 2                      # bin-analyzer containers scanning in parallel (default 3)
python runner.py benchmark --rebuild | --no-build | --fresh                           # force build / never build / ignore cached tool results
python runner.py csv [run]                                                            # per-input CSVs (also written by every benchmark run)
python runner.py compare results/run_A results/run_B --tool bin-analyzer              # delta table, regressions marked, newly missed/found inputs
python runner.py compare latest run_20261010_120000_before
```

* **Preflight** prints adapter status, free disk, whether WSL is up, and which scanners are skipped and why (bin-analyzer: Docker not running or image not built; qdrishti-binary: no QuantShield checkout).
* **Incremental build**: manifest inputs are hash-checked (cached by mtime/size in `build/hash_cache.json`); generators run only if inputs are missing or `--rebuild` is given.
* **Resumable**: every (tool version fingerprint, input sha256) result is cached in `results/cache/`; a crash or a second run only does new work. The bin-analyzer fingerprint contains the
  image id, so rebuilding the image re-runs it. `--det-sample N` inputs per tool are run twice for the determinism check.
* **Outputs**: `results/<run_id>/` (raw tool output as hard links into the cache, `meta.json`, `scores.json`, `per_input.jsonl`) and `report/<run_id>/` (`summary.md`, `index.html`, `scores.csv`, `per_input.jsonl`), copied to `report/latest/`.
* **Defaults**: Ghidra deep mode on (`--ghidra on`, sent with every request), so native and Go binaries get call-site parameters (key sizes,
  modes, curves passed as arguments) and reachability; Java / .NET / Android / Python parameters come from bytecode in every mode.
  bin-analyzer runs as **3 containers** (`crypto-bench-bin-analyzer`, `-2`, `-3` on ports 8200-8202, one shared Ghidra cache volume); each
  request takes a free container, so one slow file never queues the others, and a container whose request timed out is restarted.
* **Progress**: a one-line bar redrawn every 2 s (`[#####-----] done/total  %  scanned  cached  errors  elapsed  eta  per-tool left`), plus
  a plain line every 10 minutes (every minute when the output is redirected to a file).
* Per-tool timeouts are in `benchmark.py` (`TOOL_LIMITS`; real packages get 3x). A stored error (not a timeout) is retried once on the next run.

### Running the bin-analyzer half on a server

Only our image and the benchmark (no QDrishti code) go to the server; QDrishti's scanner runs here, and the server's
results are merged through the result cache (same image id + same input sha256 = same cache entry).
1. Here: `docker save qdrishti/bin-analyzer:0.1.0 -o E:/bin-analyzer-0.1.0.tar` and `bash tools/pack_for_server.sh /e/crypto-bench-server.tar`.
2. Server: `docker load`, untar, `pip install pyyaml jsonschema psutil`, then
   `BIN_ANALYZER_MEMORY=12g python3 runner.py benchmark --tools bin-analyzer --no-build --containers 16`.
   If the server's firewall drops host -> container traffic (published ports time out), add `BIN_ANALYZER_NETWORK=host`:
   the containers then share the host network and listen on 127.0.0.1:8200+i directly.
3. Copy `results/cache/bin-analyzer/` back into this folder, then run the normal `.enchmark.ps1 --no-build`: bin-analyzer
   comes from the cache, qdrishti-binary runs here.

Individual stages remain available: `make build | verify | run | score | report | test`.

## Layout

| path | what |
|---|---|
| `vocabulary/` | `build_vocab.py` generates `algorithms.yaml` (family / algorithm / params), `categories.yaml`, `weaknesses.yaml` |
| `generators/` | one module per input family; every generator writes input + ground truth + manifest part from one template |
| `generators/native/` | pinned library sources (`sources.py`, `sources.lock.json`), build matrix (`libs.py`), snippet tables, program/library emitters |
| `ground_truth/` | `schema.json` (answer-key format + the two scanners' CSV row formats), `public/*.json`, `holdout/*.json` (20%) |
| `inputs/` | generated artefacts (git-ignored; the holdout split is a property of ground truth, see DECISIONS) |
| `adapters/` | `bin_analyzer.py` (+ `bin_analyzer_client.py`, HTTP to the container) and `qdrishti_binary.py`: `available()`, `run()`, `normalise()` |
| `scorer/` | vocabulary resolver, three-level matcher, metrics, scoring, report |
| `results/<run>/<tool>/` | raw tool output + timing/memory (`*.raw.json`), normalised findings (`*.norm.json`), `scores.json` |
| `results/<run>/csv/` | `inputs/<type>/<input>/{bin-analyzer,qdrishti-binary}.csv` (a row per finding, then a row per miss), `summary.csv`, `side_by_side.csv` |
| `tools/annotate_answer_key.py` | fills the derived answer-key fields: layers, hiding, primitive, importance, source_location |
| `report/` | `summary.md`, `index.html` |
| `tests/` | unit tests (scorer proven on synthetic outputs with hand-computed numbers) and data/spec compliance tests |

## Reading the report

1. Start with the **coverage matrix**: it shows which categories each tool claims and how many inputs it actually processed.
2. Per-category tables give precision / recall / F1 at family, algorithm and parameter level (hierarchical credit, see DECISIONS D3).
   `-` means "not measurable", never "perfect".  The `unmapped` column counts findings whose names the vocabulary cannot place.
3. Hard cases (stripped, static, LTO, hardware crypto off, linked-only, decoys) are sliced separately.
4. Decoy hits are penalised twice (false positive plus the decoy counter).
5. Public vs holdout side by side: a large gap means tuning to the public set.
6. Runtime, peak memory, errors, timeouts and determinism are separate metrics; a failure is never scored as "found nothing".

There is no overall ranking and there never should be one.
