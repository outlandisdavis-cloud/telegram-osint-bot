"""In-memory TTL cache for async fetchers. Only non-None results are cached, so
transient failures are retried on the next request."""
from __future__ import annotations

import functools
import time
from typing import Any, Awaitable, Callable

_STORE: dict[tuple, tuple[float, Any]] = {}


def ttl(seconds: float) -> Callable[[Callable[..., Awaitable[Any]]], Callable[..., Awaitable[Any]]]:
    def decorate(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            key = (fn.__qualname__, args, tuple(sorted(kwargs.items())))
            hit = _STORE.get(key)
            if hit is not None and time.monotonic() - hit[0] < seconds:
                return hit[1]
            value = await fn(*args, **kwargs)
            if value is not None:
                _STORE[key] = (time.monotonic(), value)
            return value

        return wrapper

    return decorate


def clear() -> None:
    _STORE.clear()
