# Bharat Trust Log (BTL) Standalone C2SP v1.1.0 Witness Service (COMP-08, TB-3)
# Synthetic demo only. Mount isolated private key, token hash, and SQLite WAL volume
# at runtime; never bake private keys, .env files, or databases into the image (NF05).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/services/witnesses

WORKDIR /app

COPY pyproject.toml LICENSES.md ./
COPY packages ./packages
COPY services/witnesses ./services/witnesses

RUN pip install --no-cache-dir .

EXPOSE 8101 8102 8103

CMD ["sh", "-c", "uvicorn btl_witness.main:create_witness_app --factory --host 0.0.0.0 --port ${BTL_WITNESS_PORT:-8101}"]
