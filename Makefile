.PHONY: setup lint typecheck test check corpus corpus-smoke

setup:
	python -m venv .venv
	.venv/Scripts/pip install -e ".[dev,all]"
	.venv/Scripts/pre-commit install

lint:
	ruff check .
	ruff format --check .

typecheck:
	mypy

test:
	pytest

check: lint typecheck test

# MSYS_NO_PATHCONV avoids Git-Bash-on-Windows mangling the -v host:container
# path (it double-converts /e/... style paths otherwise); harmless elsewhere.
DOCKER := MSYS_NO_PATHCONV=1 docker

# Full evaluation corpus (all libraries x compilers x opt levels). Long-running
# — see docs/decisions/0003-engineering-standards.md. Intended for CI/dedicated
# runs, not routine interactive use.
corpus:
	$(DOCKER) build -t cbom-corpus-builder ./corpus
	$(DOCKER) run --rm -v "$(CURDIR)/corpus:/corpus" cbom-corpus-builder
	$(DOCKER) run --rm -v "$(CURDIR)/corpus:/corpus" --entrypoint python3 cbom-corpus-builder \
		/corpus/scripts/build_kotlin_fixtures.py /corpus/build/kotlin
	python corpus/scripts/validate_corpus.py

# Fast subset used to prove the build mechanism works end-to-end without
# paying for the full matrix (OpenSSL/BoringSSL dominate build time).
corpus-smoke:
	$(DOCKER) build -t cbom-corpus-builder ./corpus
	$(DOCKER) run --rm -v "$(CURDIR)/corpus:/corpus" cbom-corpus-builder \
		--libraries libsodium --compilers gcc --opt-levels O2
	python corpus/scripts/validate_corpus.py --allow-partial
