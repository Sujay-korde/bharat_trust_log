# Bharat Trust Log (BTL) Dual Independent Monitors (TB-3, COMP-09 / COMP-10)
# Synthetic demo only. Zero issuer, operator, or witness private keys mounted (NF05).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/services/monitors

WORKDIR /app

COPY pyproject.toml LICENSES.md ./
COPY packages ./packages
COPY services/monitors ./services/monitors

RUN pip install --no-cache-dir .

EXPOSE 8301 8302

CMD ["sh", "-c", "uvicorn ${BTL_MONITOR_APP:-btl_monitors.main:create_record_monitor_app} --factory --host 0.0.0.0 --port ${BTL_MONITOR_PORT:-8301}"]
