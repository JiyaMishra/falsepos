# ProofPath developer tasks. Run `make help` for the list.
# Everything runs offline once the virtual environment is installed.

PYTHON  ?= python3
VENV    ?= .venv
BIN     := $(abspath $(VENV))/bin
CODE    := code
IMAGE   ?= proofpath:local

.DEFAULT_GOAL := help
.PHONY: help venv install run desktop test test-fast coverage golden lint format check docker docker-test clean

help:  ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(BIN)/python:
	$(PYTHON) -m venv $(VENV)

venv: $(BIN)/python  ## Create the virtual environment in .venv

install: venv  ## Install pinned runtime and dev dependencies
	$(BIN)/pip install -r $(CODE)/requirements-dev.txt

run:  ## Start the web app on http://localhost:8080
	cd $(CODE) && PYTHONPATH=src $(BIN)/python -m proofpath

desktop:  ## Start the desktop window (installs pywebview from requirements-desktop.txt first)
	$(BIN)/pip install -r $(CODE)/requirements-desktop.txt
	cd $(CODE) && PYTHONPATH=src $(BIN)/python -m proofpath.desktop

test:  ## Run the full test suite
	cd $(CODE) && $(BIN)/python -m pytest

test-fast:  ## Run the tests, stopping at the first failure
	cd $(CODE) && $(BIN)/python -m pytest -x --ff

coverage:  ## Run the tests with line and branch coverage (fails below 85%); HTML report in code/htmlcov
	cd $(CODE) && $(BIN)/python -m pytest --cov --cov-report=term --cov-report=html

golden:  ## Check every verdict against the golden file (set PROOFPATH_OFFICIAL_ZIP / PROOFPATH_BENCH_DIR for all 172)
	cd $(CODE) && PYTHONPATH=src $(BIN)/python scripts/golden.py

lint:  ## Lint and check formatting (no changes made)
	cd $(CODE) && $(BIN)/ruff check . && $(BIN)/ruff format --check .

format:  ## Apply lint fixes and formatting
	cd $(CODE) && $(BIN)/ruff check --fix . && $(BIN)/ruff format .

check: lint test golden  ## Everything CI runs: lint, tests, golden verdicts

docker:  ## Build the Docker image
	docker build -t $(IMAGE) .

docker-test: docker  ## Run the tests inside the image with networking off
	docker run --rm --network=none $(IMAGE) python -m pytest -q

clean:  ## Remove caches and build output
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf $(CODE)/.pytest_cache $(CODE)/.ruff_cache $(CODE)/build $(CODE)/*.egg-info
