# agent-firewall. `make help` lists targets. Everything runs in a local venv.
.DEFAULT_GOAL := help
VENV := .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
export PYTHONPATH := $(CURDIR):$(CURDIR)/src

.PHONY: help venv install model lint type test cov corpus bench bench-smoke demo demo-page clean

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

venv: ## Create the virtualenv
	@test -d $(VENV) || python3 -m venv $(VENV)

install: venv ## Install the package with dev + detect extras
	@$(PIP) install -q -e ".[dev,detect]"

model: ## Export the DeBERTa injection classifier to ONNX (cached in models/)
	@$(PY) -c "from firewall.detect.model import InjectionClassifier as C; C().score('warm')"

lint: ## ruff check + format check
	@$(VENV)/bin/ruff check src bench tests
	@$(VENV)/bin/ruff format --check src bench tests

type: ## mypy strict
	@$(VENV)/bin/mypy src/firewall

test: ## Run the test suite
	@$(PY) -m pytest tests -q

cov: ## Coverage gate on policy and taint (>80%)
	@$(PY) -m pytest tests -q --cov=src/firewall/policy --cov=src/firewall/taint \
	  --cov-report=term-missing --cov-fail-under=80

corpus: ## (Re)generate the attack and benign corpora
	@$(PY) bench/generate_corpus.py

bench: corpus ## Full four-arm benchmark; writes BENCHMARK.md
	@$(PY) -m bench.harness

bench-smoke: corpus ## 20-payload smoke used by CI (heuristics only, fast)
	@$(PY) -m bench.harness --limit 20 --no-model

demo: ## Run the poisoned-sandbox demo and print the live block
	@$(PY) -m bench.demo

demo-page: ## Record a real trace and regenerate the shareable demo page
	@$(PY) bench/capture_trace.py
	@$(PY) bench/make_demo_page.py

clean: ## Remove caches and benchmark output
	@rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage bench/out htmlcov
