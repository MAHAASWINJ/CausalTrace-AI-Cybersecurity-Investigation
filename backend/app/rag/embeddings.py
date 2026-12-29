"""Embedding backends.

``auto``                    (default) ``onnx`` if its model has been downloaded, otherwise ``hashing``.
``onnx``                    all-MiniLM-L6-v2 run by ONNX Runtime on the CPU: semantic, 384-d, about 23 MB, no
                            PyTorch. ``python -m scripts.fetch_models`` downloads the pinned files.
``hashing``                 deterministic signed feature hashing of word unigrams/bigrams and
                            character trigrams (dimension = EMBEDDING_DIM). Lexical, not
                            semantic; needs no downloads and is used in tests.
``sentence-transformers``   a Sentence Transformers model (default all-MiniLM-L6-v2, 384-d).
                            Install with ``pip install -r requirements-ml.txt``.

Each chunk stores the name of the model that embedded it; retrieval only compares
vectors produced by the active backend (re-index after switching).
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
import threading
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from app.core.config import get_settings

logger = logging.getLogger("causaltrace.embeddings")

_TOKEN = re.compile(r"[a-z0-9][a-z0-9._\-]*")
STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is", "are", "was", "be", "by", "with", "as",
        "at", "this", "that", "it", "from", "which", "what", "why", "how", "does", "do", "can", "should", "any"}


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in STOP]


_SUFFIXES = ("ations", "ation", "ions", "ion", "ings", "ing", "ers", "ed", "es", "ly", "s")
KEYWORD_STOP = STOP | {"did", "has", "have", "had", "was", "were", "will", "would", "could", "about", "into", "out",
                       "over", "there", "their", "they", "them", "then", "than", "also", "not", "no", "yes", "me",
                       "my", "i", "you", "we", "our", "work", "works", "tell", "explain", "show", "give"}


def stem(t: str) -> str:
    """Very light suffix stripping so 'detection'/'detect', 'logons'/'logon' match (keyword scoring only)."""
    for suf in _SUFFIXES:
        if len(t) > len(suf) + 3 and t.endswith(suf):
            return t[: -len(suf)]
    return t


def keyword_tokens(text: str) -> list[str]:
    return [stem(t) for t in _TOKEN.findall(text.lower()) if t not in KEYWORD_STOP and len(t) > 1]


class HashingEmbedder:
    def __init__(self, dim: int):
        self.dim = dim
        self.name = f"hashing-v1-{dim}"

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        toks = tokenize(text)
        feats: dict[str, float] = {}
        for t in toks:
            feats["w:" + t] = feats.get("w:" + t, 0) + 1.0
        for a, b in zip(toks, toks[1:], strict=False):
            feats[f"b:{a}_{b}"] = feats.get(f"b:{a}_{b}", 0) + 0.7
        for t in toks:
            padded = f" {t} "
            for i in range(len(padded) - 2):
                g = "c:" + padded[i:i + 3]
                feats[g] = feats.get(g, 0) + 0.25
        for f, c in feats.items():
            h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "little")
            v[h % self.dim] += (1.0 if (h >> 63) & 1 else -1.0) * (1.0 + math.log(c))
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / n for x in v]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]


ONNX_REPO = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
ONNX_FILES = {  # local name -> (path in the repository, SHA-256)
    "model.onnx": ("onnx/model_quint8_avx2.onnx", "b941bf19f1f1283680f449fa6a7336bb5600bdcd5f84d10ddc5cd72218a0fd21"),
    "tokenizer.json": ("tokenizer.json", "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037"),
}


def onnx_model_dir() -> Path:
    return get_settings().embedding_model_dir / "all-MiniLM-L6-v2"


def onnx_model_present() -> bool:
    return all((onnx_model_dir() / name).is_file() for name in ONNX_FILES)


def _sha256(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def fetch_onnx_model() -> Path:
    """Download the pinned model files that are missing or damaged. A file is only put in place once its
    checksum matches."""
    import httpx

    folder = onnx_model_dir()
    folder.mkdir(parents=True, exist_ok=True)
    for name, (remote, sha) in ONNX_FILES.items():
        target = folder / name
        if target.is_file() and _sha256(target) == sha:
            continue
        part = target.with_suffix(target.suffix + ".part")
        with httpx.stream("GET", f"{ONNX_REPO}/{remote}", follow_redirects=True, timeout=60) as r, part.open("wb") as fh:
            r.raise_for_status()
            for block in r.iter_bytes():
                fh.write(block)
        if _sha256(part) != sha:
            part.unlink()
            raise RuntimeError(f"{name}: the downloaded file does not match the pinned checksum")
        part.replace(target)
        logger.info("downloaded %s", target)
    return folder


class OnnxEmbedder:
    dim = 384
    name = "all-MiniLM-L6-v2-onnx-q8"

    def __init__(self) -> None:
        import onnxruntime
        from tokenizers import Tokenizer

        folder = onnx_model_dir()
        for name, (_, sha) in ONNX_FILES.items():
            if _sha256(folder / name) != sha:
                raise RuntimeError(f"{folder / name} is damaged; run python -m scripts.fetch_models")
        self._tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        self._tokenizer.enable_truncation(256)
        self._tokenizer.enable_padding()
        options = onnxruntime.SessionOptions()
        options.intra_op_num_threads = 2  # leaves the other cores to the API and a local language model
        self._session = onnxruntime.InferenceSession(str(folder / "model.onnx"), options, providers=["CPUExecutionProvider"])
        self._inputs = {i.name for i in self._session.get_inputs()}
        self._lock = threading.Lock()  # padding makes the tokenizer stateful

    def embed(self, texts: list[str]) -> list[list[float]]:
        import numpy as np

        out: list[list[float]] = []
        for start in range(0, len(texts), 32):
            with self._lock:
                batch = self._tokenizer.encode_batch(texts[start : start + 32])
            mask = np.array([e.attention_mask for e in batch], dtype=np.int64)
            feed = {"input_ids": np.array([e.ids for e in batch], dtype=np.int64), "attention_mask": mask,
                    "token_type_ids": np.array([e.type_ids for e in batch], dtype=np.int64)}
            hidden = self._session.run(None, {k: v for k, v in feed.items() if k in self._inputs})[0]
            mean = (hidden * mask[..., None]).sum(axis=1) / np.maximum(mask.sum(axis=1, keepdims=True), 1)
            out += (mean / np.maximum(np.linalg.norm(mean, axis=1, keepdims=True), 1e-9)).tolist()
        return out


class SentenceTransformerEmbedder:
    def __init__(self, model_name: str, dim: int):
        from sentence_transformers import SentenceTransformer  # optional dependency

        self._model = SentenceTransformer(model_name)
        actual = self._model.get_sentence_embedding_dimension()
        if actual != dim:
            raise ValueError(f"model {model_name} produces {actual}-d vectors but EMBEDDING_DIM={dim}")
        self.dim = dim
        self.name = model_name

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(map(float, v)) for v in self._model.encode(texts, normalize_embeddings=True, batch_size=32)]


@lru_cache
def get_embedder() -> Embedder:
    s = get_settings()
    if s.embedding_backend == "sentence-transformers":
        return SentenceTransformerEmbedder(s.embedding_model, s.embedding_dim)
    if s.embedding_backend == "onnx" or (s.embedding_backend == "auto" and s.embedding_dim == 384 and onnx_model_present()):
        return OnnxEmbedder()
    if s.embedding_backend == "auto":
        logger.warning("semantic embedding model not found: search is keyword-based until it is downloaded with "
                       "python -m scripts.fetch_models")
    return HashingEmbedder(s.embedding_dim)


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)
