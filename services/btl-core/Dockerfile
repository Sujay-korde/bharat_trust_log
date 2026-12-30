# Bharat Trust Log (BTL) Core Service (TB-2) — Stage E2.3 container stub
# Synthetic demo only. Mount private keys and SQLite WAL volume at runtime;
# never bake private keys, .env files, or databases into the image (NF05).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/services/btl-core

WORKDIR /app

COPY pyproject.toml LICENSES.md ./
COPY packages ./packages
COPY services/btl-core ./services/btl-core

RUN pip install --no-cache-dir .

EXPOSE 8000

CMD ["uvicorn", "btl_core.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
