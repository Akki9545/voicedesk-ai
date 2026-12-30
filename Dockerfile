# Hinglish AI Voice Calling Agent — Linux container for Railway / cloud deploys.
# Keeps local development (venv + `uvicorn app.main:app --reload`) untouched.

FROM python:3.11-slim

# Prevent Python from writing .pyc files and keep stdout line-buffered so
# uvicorn logs stream out of the container in real time.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install dependencies first so the layer is cached until requirements change.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code (static frontends, app package, config).
COPY app/ ./app/
COPY static/ ./static/

# Cloud data volume: mount a persistent volume here and set
#   DB_PATH=/data/voice_saas.db
# so the SQLite database survives container rebuilds.
# The app creates the parent directory automatically on startup.

EXPOSE 8000

CMD sh -c "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"
