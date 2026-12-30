# Bharat Trust Log (BTL) Mock Department Emulator (TB-1, COMP-01/02/12)
# Synthetic demo only. Mount isolated keys, HMAC secret, token hash, and SQLite WAL
# volume at runtime; never bake private keys, .env files, or DBs into the image (NF05).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/services/dept-emulators

WORKDIR /app

COPY pyproject.toml LICENSES.md ./
COPY packages ./packages
COPY services/dept-emulators ./services/dept-emulators

RUN pip install --no-cache-dir .

EXPOSE 8201 8202 8203

CMD ["sh", "-c", "uvicorn btl_dept.main:create_dept_app --factory --host 0.0.0.0 --port ${BTL_DEPT_PORT:-8201}"]
