# Bharat Trust Log (BTL) — Stage E0/E1/E2/E3/E4 Orchestration Makefile
# Synthetic demo only. Never use with real PII or live government APIs.

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
MYPY ?= .venv/bin/mypy

.PHONY: keys schemas test lint typecheck reset serve-core dev demo-faults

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

serve-core:
	PYTHONPATH=.:services/btl-core $(PYTHON) -m uvicorn btl_core.main:create_app --factory --host 127.0.0.1 --port 8000

dev: serve-core

demo-faults:
	@echo "Stub: Stage E3 fault-injection drills (FS-01..FS-12) not yet implemented."
