.DEFAULT_GOAL := help
.PHONY: help clean setup check-python check-uv reset build unit-test ui-test coverage test lint typecheck static quality sca sast ast all version major minor patch dev start stop restart release update audit doc

PYTHON ?= python3
UV ?= uv
DEV_RUN = $(UV) run --locked --group dev

##@ Developer workflow
help: ## Show available commands
	@command -v "$(PYTHON)" >/dev/null 2>&1 || { echo 'BLOCKED: Python executable not found' >&2; exit 2; }
	@$(PYTHON) scripts/make_help.py Makefile

clean: ## Remove known generated Python bytecode and coverage data
	@$(PYTHON) scripts/clean.py

check-python:
	@command -v "$(PYTHON)" >/dev/null 2>&1 || { echo 'BLOCKED: Python executable not found' >&2; exit 2; }
	@$(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 2)' || { echo 'BLOCKED: Python 3.11+ required' >&2; exit 2; }

check-uv:
	@command -v "$(UV)" >/dev/null 2>&1 || { echo 'BLOCKED: install uv to run locked developer tools' >&2; exit 2; }

setup: ## Restore locked developer tools and install MesenCE if missing
	@$(MAKE) check-python
	@$(MAKE) check-uv
	@$(UV) sync --locked --group dev
	@$(PYTHON) scripts/install_mesen.py

reset: ## Clean, then check setup
	@$(MAKE) clean && $(MAKE) setup

build: ## Check Python syntax (no distributable build configured)
	@$(MAKE) check-python
	@$(PYTHON) -m py_compile src/server.py src/test_server.py src/test_install_mesen.py scripts/install_mesen.py scripts/make_help.py scripts/clean.py tests/test_makefile.py tests/test_make_help.py tests/test_clean.py
	@echo 'PASS: Python syntax compiled; no distributable package configured'

##@ Tests and quality
unit-test: ## Run mock-backed unit and Makefile recipe tests
	@$(MAKE) check-uv
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. $(DEV_RUN) python -m unittest discover -s src -p 'test_*.py' -v
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. $(DEV_RUN) python -m unittest discover -s tests -p 'test_*.py' -v

ui-test: ## N/A: no browser UI exists in this stdio server
	@echo 'N/A: no browser UI or UI test suite'

coverage: ## Run production coverage and enforce at least 80%
	@$(MAKE) check-uv
	@$(DEV_RUN) coverage erase
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. $(DEV_RUN) coverage run -m unittest discover -s src -p 'test_*.py' -q
	@PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. $(DEV_RUN) coverage run -a -m unittest discover -s tests -p 'test_*.py' -q
	@$(DEV_RUN) coverage report

test: ## Run unit tests, UI applicability check, and coverage
	@$(MAKE) unit-test && $(MAKE) ui-test && $(MAKE) coverage

lint: ## Check Python syntax and undefined names with Ruff
	@$(MAKE) check-uv
	@$(DEV_RUN) ruff check --select E4,E7,E9,F src scripts tests

typecheck: ## Type-check server with locked mypy
	@$(MAKE) check-uv
	@$(DEV_RUN) mypy --follow-imports=silent --ignore-missing-imports src/server.py src/mesen_re

##@ Static and security checks
static: ## Check bug-prone Python patterns with Ruff
	@$(MAKE) check-uv
	@$(DEV_RUN) ruff check --select B src/server.py src/test_server.py src/test_install_mesen.py scripts/install_mesen.py scripts/make_help.py scripts/clean.py scripts/make_test_rom.py src/mesen_re tests

quality: ## Run lint, typecheck, then static analysis
	@$(MAKE) lint && $(MAKE) typecheck && $(MAKE) static

sca: ## Audit locked development dependencies against PyPI advisories
	@$(MAKE) check-uv
	@tmp=$$(mktemp "$${TMPDIR:-/tmp}/mesen-sca.XXXXXX") || exit 2; \
	  $(UV) export --locked --only-group dev --no-emit-project --format requirements-txt --output-file "$$tmp" >/dev/null && \
	  $(DEV_RUN) pip-audit --disable-pip --no-deps -r "$$tmp"; \
	  result=$$?; rm -f "$$tmp"; \
	  if [ "$$result" -eq 0 ]; then echo 'PASS: locked development dependencies audited'; fi; \
	  exit "$$result"

sast: ## Scan server and installer with locked Bandit (medium/high)
	@$(MAKE) check-uv
	@$(DEV_RUN) bandit -q -ll -r src/server.py src/mesen_re scripts/install_mesen.py scripts/make_test_rom.py
	@echo 'PASS: Bandit found no medium/high Python findings'

ast: ## Run dependency check then source scan; no DAST/IAST
	@$(MAKE) sca && $(MAKE) sast

all: ## Reset, build, test, quality, then application security checks
	@$(MAKE) reset && $(MAKE) build && $(MAKE) test && $(MAKE) quality && $(MAKE) ast

audit: ## BLOCKED: Cloudflare agent audit needs a sandboxed agent
	@echo 'BLOCKED: no verified sandboxed, programmatically invocable Cloudflare security-audit-skill agent is configured' >&2; exit 2

##@ Application lifecycle
dev: ## N/A: no hot-reload mode exists for this stdio server
	@echo 'N/A: no genuine hot-reload mode is configured'

start: ## Run stdio MCP server in foreground (client owns process)
	@command -v "$(PYTHON)" >/dev/null 2>&1 || { echo 'BLOCKED: Python executable not found' >&2; exit 2; }
	@$(PYTHON) -B src/server.py

stop: ## BLOCKED: stdio client owns the server process
	@echo 'BLOCKED: no Make-owned persistent process; close the MCP client session' >&2; exit 2

restart: ## BLOCKED: no managed process lifecycle exists
	@echo 'BLOCKED: cannot safely restart a client-owned stdio process' >&2; exit 2

##@ Versioning and release
version: ## Show project version from pyproject.toml
	@$(MAKE) check-uv
	@$(UV) version --short

major: ## BLOCKED: major release bump needs a versioning policy
	@echo 'BLOCKED: no release versioning policy is configured; pyproject.toml is development metadata' >&2; exit 2

minor: ## BLOCKED: minor release bump needs a versioning policy
	@echo 'BLOCKED: no release versioning policy is configured; pyproject.toml is development metadata' >&2; exit 2

patch: ## BLOCKED: patch release bump needs a versioning policy
	@echo 'BLOCKED: no release versioning policy is configured; pyproject.toml is development metadata' >&2; exit 2

update: ## Upgrade within declared tool-version ranges and rerun checks
	@$(MAKE) check-uv
	@$(UV) lock --upgrade
	@$(UV) sync --locked --group dev
	@$(MAKE) test
	@$(MAKE) quality
	@$(MAKE) ast

release: ## BLOCKED: publishing needs release infrastructure
	@echo 'BLOCKED: release requires a Git remote, artifact destination, credentials, release policy, and explicit publishing authorisation; no publish or preview is configured' >&2; exit 2

##@ Documentation
doc: ## Regenerate docs/make-targets.md at a stable width
	@$(PYTHON) scripts/make_help.py Makefile --markdown --width 100 --output docs/make-targets.md
