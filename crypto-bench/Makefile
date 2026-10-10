# crypto-bench - tool-neutral cryptography-detection benchmark.  Needs: Python 3.11+, GNU make; Linux-side builds run in WSL/Linux.
PYTHON ?= python
TOOLS  ?= all
JOBS   ?= 4

.PHONY: benchmark all build verify run score report test status clean-results

build:            ## generate every input, ground truth and manifest.json (third-party libraries: add LIBS=1)
	$(PYTHON) runner.py build $(if $(LIBS),--with-libs,)

verify:           ## integrity of inputs vs manifest, then rebuild into build/verify and compare sha256
	$(PYTHON) runner.py verify $(if $(LIBS),--with-libs,)

run:              ## run adapters (TOOLS=cbom-scan,capa,... or all) on every input
	$(PYTHON) runner.py run --tools $(TOOLS) --jobs $(JOBS) $(RUNFLAGS)

score:            ## match the latest run's stored raw output against ground truth
	$(PYTHON) runner.py score

report:           ## report/summary.md and report/index.html
	$(PYTHON) runner.py report --rescore

status:           ## which adapters can run here
	$(PYTHON) runner.py status

test:
	$(PYTHON) -m pytest -q

all: build verify run score report

benchmark:        ## unattended end-to-end run: make benchmark ARGS="--sample 200 --label smoke"
	$(PYTHON) runner.py benchmark $(ARGS)
