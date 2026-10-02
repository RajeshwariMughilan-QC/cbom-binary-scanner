.PHONY: setup lint typecheck test check generated vendor corpus corpus-smoke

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

# The knowledge base is generated from vendored snapshots (see
# docs/plans/x1-knowledge-base-expansion.md). The generated modules are checked
# in, so this verifies the checked-in copy matches a fresh generation rather
# than regenerating during a build.
generated:
	python scripts/generate_curves.py --check
	python scripts/generate_identity.py --check
	python scripts/generate_des_tables.py --check
	python scripts/generate_constant_tables.py --check
	python scripts/generate_hooks.py --check
	python scripts/generate_ciphersuites.py --check
	python scripts/generate_capa_constants.py --check
	python scripts/generate_vocabulary.py --check
	python scripts/harvest_symbols.py --check
	python scripts/compile_x1.py --check

check: lint typecheck generated test

# Re-fetches upstream knowledge-base snapshots into vendor/<source>/<date>/.
# Deliberately NOT part of `check`: it is the only thing in this repo that
# touches the network, and a new snapshot is a reviewed change, not a build step.
vendor:
	python scripts/vendor_fetch.py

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
