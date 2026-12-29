# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app/backend

# Optional: install Sentence Transformers (+ CPU torch) for semantic embeddings
ARG INSTALL_ML_EXTRAS=false

COPY backend/requirements.txt backend/requirements-ml.txt ./
RUN pip install -r requirements.txt \
 && if [ "$INSTALL_ML_EXTRAS" = "true" ]; then pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements-ml.txt; fi

COPY backend/ ./
COPY knowledge-base/ /app/knowledge-base/
COPY datasets/ /app/datasets/

# Semantic embedding model (pinned revision and checksum). Kept outside the ml-models volume.
ENV EMBEDDING_MODEL_DIR=/app/embeddings
RUN python -m scripts.fetch_models

RUN useradd --create-home --uid 10001 causaltrace \
 && mkdir -p /app/backend/var /app/ml-models \
 && chown -R causaltrace:causaltrace /app
USER causaltrace

ENV DATA_DIR=/app/backend/var \
    MODEL_DIR=/app/ml-models \
    KNOWLEDGE_DIR=/app/knowledge-base

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=4).status==200 else 1)"

# Apply migrations, then serve
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --workers 2"]
