"""Small thread-safe TTL cache used for threat-intelligence lookups."""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Callable

from .config import settings

_lock = threading.Lock()
_store: dict[str, tuple[float, Any]] = {}


def cache_key(provider: str, target: str) -> str:
    digest = hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest()
    return f"{provider}:{digest}"


def get(key: str) -> Any | None:
    with _lock:
        item = _store.get(key)
        if not item:
            return None
        expires_at, value = item
        if time.monotonic() > expires_at:
            _store.pop(key, None)
            return None
        return value


_MAX_ENTRIES = 2048


def set(key: str, value: Any, ttl: int | None = None) -> None:
    now = time.monotonic()
    with _lock:
        if len(_store) >= _MAX_ENTRIES and key not in _store:
            expired = [k for k, (exp, _) in _store.items() if now > exp]
            for k in expired:
                del _store[k]
            if len(_store) >= _MAX_ENTRIES:
                # Evict oldest entry (insertion order in Python 3.7+)
                oldest = next(iter(_store))
                del _store[oldest]
        _store[key] = (now + (ttl if ttl is not None else settings.cache_ttl_seconds), value)


def clear() -> None:
    with _lock:
        _store.clear()


async def cached(provider: str, target: str, producer: Callable, ttl: int | None = None) -> Any:
    """Return a cached result or compute, store and return it."""
    key = cache_key(provider, target)
    hit = get(key)
    if hit is not None:
        return hit
    value = await producer()
    set(key, value, ttl)
    return value
