# ml-models

Trained Isolation Forest artifacts (`<name>-<version>.joblib`) are written here by the anomaly service
(`MODEL_DIR`). They are not committed (see `.gitignore`). Each artifact's SHA-256 is stored in the
`model_versions` table and verified before the file is loaded; artifacts from other sources are never loaded.

`embeddings/all-MiniLM-L6-v2/` holds the semantic embedding model used for knowledge search and for understanding
questions (Apache-2.0, about 23 MB, runs on the CPU with ONNX Runtime). `python -m scripts.fetch_models` (from
`backend/`) downloads it; its revision and SHA-256 are pinned in `backend/app/rag/embeddings.py`. Without it, search
falls back to keywords.
