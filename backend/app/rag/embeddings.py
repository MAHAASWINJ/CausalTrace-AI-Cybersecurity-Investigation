"""Embedding backends.

``hashing``                 deterministic signed feature hashing of word unigrams/bigrams and
                            character trigrams (dimension = EMBEDDING_DIM). Lexical, not
                            semantic; needs no downloads and is used by default and in tests.
``sentence-transformers``   a Sentence Transformers model (default all-MiniLM-L6-v2, 384-d).
                            Install with ``pip install -r requirements-ml.txt``.

Each chunk stores the name of the model that embedded it; retrieval only compares
vectors produced by the active backend (re-index after switching).
"""
from __future__ import annotations

import hashlib
import math
import re
from functools import lru_cache
from typing import Protocol

from app.core.config import get_settings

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
    return HashingEmbedder(s.embedding_dim)


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)
