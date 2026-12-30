# Bharat Trust Log (BTL) — Stage E0/E1/E2/E3/E4 Orchestration Makefile
# Synthetic demo only. Never use with real PII or live government APIs.

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
MYPY ?= .venv/bin/mypy

.PHONY: keys schemas test lint typecheck reset dev demo-faults

keys:
	$(PYTHON) scripts/gen_dev_keys.py

schemas:
	$(PYTHON) -m packages.btl_contracts.export_schemas

test:
	$(PYTEST) -v

lint:
	$(RUFF) check packages scripts tests

typecheck:
	$(MYPY) --strict packages scripts

reset:
	rm -rf keys/private data/*.db data/*.db-wal data/*.db-shm

dev:
	@echo "Stub: Stage E2/E3 runtime services not yet implemented. Run 'make schemas && make keys && make test'."

demo-faults:
	@echo "Stub: Stage E3 fault-injection drills (FS-01..FS-12) not yet implemented."
