# Bharat Trust Log (BTL) — Stage E0/E1/E2/E3/E4 Orchestration Makefile
# Synthetic demo only. Never use with real PII or live government APIs.

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
MYPY ?= .venv/bin/mypy

.PHONY: keys schemas seed test lint typecheck reset serve-core dev demo-faults web-dev web-build web-test

keys:
	$(PYTHON) scripts/gen_dev_keys.py

schemas:
	$(PYTHON) -m packages.btl_contracts.export_schemas

seed:
	$(PYTHON) scripts/seed_synthetic.py

test:
	$(PYTEST) -v

lint:
	$(RUFF) check packages scripts services tests

typecheck:
	$(MYPY) --strict packages scripts

reset:
	rm -rf keys/private data/*.db data/*.db-wal data/*.db-shm

serve-core:
	PYTHONPATH=.:services/btl-core $(PYTHON) -m uvicorn btl_core.main:create_app --factory --host 127.0.0.1 --port 8000

dev: serve-core

demo-faults:
	$(PYTHON) scripts/simulate_faults.py --drill all

web-dev:
	cd apps/verifier-pwa && npm run dev

web-build:
	cd apps/verifier-pwa && npm run build

web-test:
	cd apps/verifier-pwa && npm test
