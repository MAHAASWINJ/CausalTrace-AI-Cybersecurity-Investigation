"""Download the semantic embedding model (about 23 MB): python -m scripts.fetch_models"""
from __future__ import annotations

import logging

from app.rag.embeddings import fetch_onnx_model

if __name__ == "__main__":
    logging.basicConfig(level="INFO", format="%(levelname)s %(message)s")
    fetch_onnx_model()
