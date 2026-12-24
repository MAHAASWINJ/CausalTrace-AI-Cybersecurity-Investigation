"""Small key-value abstraction backed by Redis, with an in-process fallback.

Redis is used for token revocation, rate limiting and short-lived caches.
When REDIS_URL is unset (unit tests, single-process deployments) an in-memory store
with identical semantics is used instead.
"""
from __future__ import annotations

import logging
import threading
import time
from functools import lru_cache
from typing import Protocol

from app.core.config import get_settings

logger = logging.getLogger("causaltrace.kv")


class KVStore(Protocol):
    backend: str

    def get(self, key: str) -> str | None: ...
    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None: ...
    def incr_window(self, key: str, window_seconds: int) -> int: ...
    def ping(self) -> bool: ...


class MemoryStore:
    backend = "memory"

    def __init__(self) -> None:
        self._data: dict[str, tuple[str, float | None]] = {}
        self._lock = threading.Lock()

    def _alive(self, key: str) -> tuple[str, float | None] | None:
        item = self._data.get(key)
        if item and item[1] is not None and item[1] < time.time():
            self._data.pop(key, None)
            return None
        return item

    def get(self, key: str) -> str | None:
        with self._lock:
            item = self._alive(key)
            return item[0] if item else None

    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        with self._lock:
            self._data[key] = (value, time.time() + ttl_seconds if ttl_seconds else None)

    def incr_window(self, key: str, window_seconds: int) -> int:
        with self._lock:
            item = self._alive(key)
            count = int(item[0]) + 1 if item else 1
            expiry = item[1] if item else time.time() + window_seconds
            self._data[key] = (str(count), expiry)
            return count

    def ping(self) -> bool:
        return True

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


class RedisStore:
    backend = "redis"

    def __init__(self, url: str) -> None:
        import redis

        self._r = redis.Redis.from_url(url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)

    def get(self, key: str) -> str | None:
        return self._r.get(key)

    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        self._r.set(key, value, ex=ttl_seconds)

    def incr_window(self, key: str, window_seconds: int) -> int:
        pipe = self._r.pipeline()
        pipe.incr(key)
        pipe.expire(key, window_seconds, nx=True)
        count, _ = pipe.execute()
        return int(count)

    def ping(self) -> bool:
        try:
            return bool(self._r.ping())
        except Exception:
            return False


@lru_cache
def kv_store() -> KVStore:
    url = get_settings().redis_url
    if url:
        store = RedisStore(url)
        if store.ping():
            return store
        logger.warning("Redis unreachable at configured REDIS_URL; using in-memory store")
    return MemoryStore()
