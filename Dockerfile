# Vigil — Read-Only Incident Triage & SRE Mission Control (Production / Railway)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
# Install only lightweight runtime + web dependencies (no Playwright/Chromium in prod image)
RUN pip install --no-cache-dir "fastapi>=0.115.0" "uvicorn>=0.32.0"

COPY vigil ./vigil
COPY scenarios ./scenarios
COPY artifacts ./artifacts
COPY docs ./docs
COPY README.md .env.example ./

EXPOSE 8000

# Respect Railway's injected $PORT (falls back to 8000 locally)
CMD ["sh", "-c", "uvicorn vigil.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
