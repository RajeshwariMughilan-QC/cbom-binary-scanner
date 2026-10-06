.PHONY: all build verify run score report test

PYTHON ?= python

build:
	$(PYTHON) runner.py build

verify:
	$(PYTHON) runner.py verify

run:
	$(PYTHON) runner.py run --tools $(or $(TOOLS),all)

score:
	$(PYTHON) runner.py score

report:
	$(PYTHON) runner.py report

test:
	pytest -v

all: build verify run score report
