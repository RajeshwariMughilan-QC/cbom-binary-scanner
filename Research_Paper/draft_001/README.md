# draft_001

| file | what |
|---|---|
| `main.tex`, `main.pdf` | the paper (IEEEtran conference) |
| `references.bib` | bibliography (IEEE style via BibTeX) |
| `numbers.tex`, `tables/*.tex` | **generated**; never edit by hand |
| `figures/fig_*.pdf` | figures used by the paper (PNG copies for preview) |
| `figures/drawio/*.drawio` | editable draw.io sources of Figs. 1-4; `gen_diagrams.py` regenerates and exports them |
| `experiments/` | every script that produces a number or plot in the paper |
| `PLAN.md` | the plan written before the paper |

## Rebuild

```
# 1. main results under answer keys v1 and v2 (no tool is re-run)
.venv/Scripts/python.exe Research_Paper/draft_001/experiments/main/rescore.py v1
.venv/Scripts/python.exe Research_Paper/draft_001/experiments/main/rescore.py v2
# 2. robustness slices and runtime data, then plots (matplotlib)
python Research_Paper/draft_001/experiments/plots/slices.py
python Research_Paper/draft_001/experiments/plots/make_plots.py
# 3. lane ablation (scans every input once, ~1 h with 6 workers), then scoring
.venv/Scripts/python.exe Research_Paper/draft_001/experiments/ablation/run_all.py crypto-bench/results/ablation_20261019 --jobs 6
.venv/Scripts/python.exe Research_Paper/draft_001/experiments/ablation/score_ablation.py crypto-bench/results/ablation_20261019
# 4. vendor-binary case study (Windows paths of the installed products are in the script)
.venv/Scripts/python.exe Research_Paper/draft_001/experiments/casestudy/case_study.py
# 5. tables and macros
.venv/Scripts/python.exe Research_Paper/draft_001/experiments/gen_tables.py
# 6. diagrams (needs draw.io desktop) and the PDF (TeX Live; WSL works)
python Research_Paper/draft_001/figures/drawio/gen_diagrams.py
latexmk -pdf main.tex
```

## Open items before submission

* Co-authors, affiliations, acknowledgements (`TODO` comments in `main.tex`).
* Blind audit of the answer key (error rate unknown), generator fixes C1-C4, linker maps for also-present, fresh holdout: the paper reports these as limitations.
* Rename `\sys` / `\bench` in one place in the preamble if other names are wanted.
