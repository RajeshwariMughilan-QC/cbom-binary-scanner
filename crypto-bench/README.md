# crypto-bench - a tool-neutral benchmark for cryptography detection

Measures how well any tool finds cryptography in compiled software, packages, keys and configuration, and scores each tool only on
the categories it claims.  Specification: `../../crypto-detection-benchmark-spec.md` (outside the repo).  Every judgement call is in
[DECISIONS.md](DECISIONS.md).

**No ground truth was created from a detection tool's output.**  Expected findings come from generated source, build recipes, a
library's own build-time self-listing, the command that created a key/certificate, or the text of a configuration (plus documented
server defaults, cited per finding).  `tests/test_ground_truth.py` enforces that no derivation or evidence cites a tool; any later
correction is logged with its reason in `ground_truth/CHANGELOG.md`.

## Quick start

```
python -m venv .venv && .venv/bin/pip install pyyaml jsonschema pytest psutil yara-python   # Python 3.11+
make build            # inputs + ground truth + manifest.json   (LIBS=1 also builds third-party libraries from source: hours)
make verify           # manifest integrity, then rebuild into build/verify and compare sha256
make run TOOLS=all    # every adapter available on this machine
make score report     # report/summary.md and report/index.html
make test
```

Linux-side generation (compilers, cross toolchains, Go, Rust, mingw-w64, squashfs, upx) runs in WSL Ubuntu 24.04 or any Linux;
`generators/build_all.py` dispatches each step to the right environment (`generators/steps.txt` lists the extra steps).  Third-party
detection tools are installed by `tools/install_linux_tools.sh`, `tools/install_go.sh` and `tools/install_windows_tools.ps1`; versions are
recorded in every result's `meta.json`.  Adapters report honestly when a tool cannot run (`make status`).

## How to run the benchmark

One command does everything (preflight, incremental build, resumable parallel runs of every available tool, scoring, report):

```
python runner.py benchmark                       # or: make benchmark   /   .enchmark.ps1   (Windows)
python runner.py benchmark --sample 300 --label smoke          # fast stratified smoke subset (deterministic)
python runner.py benchmark --tools cbom-scan,capa --splits public --categories native-constants,certs --jobs 6
python runner.py benchmark --cbom-scan-path D:\scanner-checkout --label after-fix     # test another checkout of our scanner
python runner.py benchmark --scanner-ref abc1234 --label before                       # test a git ref (worktree under build/scanner/)
python runner.py benchmark --rebuild | --no-build | --fresh                           # force build / never build / ignore cached tool results
python runner.py compare results/run_A results/run_B --tool cbom-scan                 # delta table, regressions marked, newly missed/found inputs
python runner.py compare latest run_20261010_120000_before
```

* **Preflight** prints adapter status, free disk, whether WSL is up, and which tools are skipped and why (MobSF needs a server, cve-bin-tool needs its database).
* **Incremental build**: manifest inputs are hash-checked (cached by mtime/size in `build/hash_cache.json`); generators run only if inputs are missing or `--rebuild` is given.
* **Resumable**: every (tool version fingerprint, input sha256) result is cached in `results/cache/`; a crash or a second run only does new work. The cbom-scan fingerprint contains the scanner
  git sha and a `+dirty` flag. `--det-sample N` inputs per tool are run twice for the determinism check.
* **Outputs**: `results/<run_id>/` (raw tool output as hard links into the cache, `meta.json`, `scores.json`, `per_input.jsonl`) and `report/<run_id>/` (`summary.md`, `index.html`, `scores.csv`, `per_input.jsonl`), copied to `report/latest/`.
* Per-tool timeouts and parallelism caps are in `benchmark.py` (`TOOL_LIMITS`); long runs print one progress line every 45 s.

Individual stages remain available: `make build | verify | run | score | report | test`.

## Layout

| path | what |
|---|---|
| `vocabulary/` | `build_vocab.py` generates `algorithms.yaml` (family / algorithm / params), `categories.yaml`, `weaknesses.yaml` |
| `generators/` | one module per input family; every generator writes input + ground truth + manifest part from one template |
| `generators/native/` | pinned library sources (`sources.py`, `sources.lock.json`), build matrix (`libs.py`), snippet tables, program/library emitters |
| `ground_truth/` | `schema.json`, `public/*.json`, `holdout/*.json` (blind 20%), `CHANGELOG.md` |
| `inputs/` | generated artefacts (git-ignored; the holdout split is a property of ground truth, see DECISIONS) |
| `adapters/` | one adapter per tool: `available()`, `run()`, `normalise()` |
| `scorer/` | vocabulary resolver, three-level matcher, metrics, scoring, report |
| `results/<run>/<tool>/` | raw tool output + timing/memory (`*.raw.json`), normalised findings (`*.norm.json`), `scores.json` |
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
