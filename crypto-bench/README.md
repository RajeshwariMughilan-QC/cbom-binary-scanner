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
