"""Async Redis integration for working state, caching, and Redis Streams (P1-12).

Includes a deterministic InMemoryRedisBackend implementing the same subset of
key-value and stream operations for isolated testing without external Redis.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict, deque
from typing import Any, Protocol

from redis.asyncio import Redis as AsyncRedis

from backend.config.settings import Settings, get_settings


class RedisBackend(Protocol):
    """Minimal typed contract for working state and Redis Streams."""

    async def ping(self) -> bool: ...
    async def set_json(
        self, key: str, value: dict[str, Any], ttl_seconds: int | None = None
    ) -> None: ...
    async def get_json(self, key: str) -> dict[str, Any] | None: ...
    async def delete(self, key: str) -> None: ...
    async def xadd(self, stream: str, fields: dict[str, str], maxlen: int = 10000) -> str: ...
    async def xrange(
        self, stream: str, start: str = "-", count: int = 100
    ) -> list[tuple[str, dict[str, str]]]: ...
    async def xread_next(
        self,
        stream: str,
        last_id: str,
        block_ms: int = 1000,
        count: int = 50,
    ) -> list[tuple[str, dict[str, str]]]: ...
    async def close(self) -> None: ...


class RedisClient:
    """Production async Redis client backed by redis-py."""

    def __init__(self, url: str) -> None:
        self._client: AsyncRedis = AsyncRedis.from_url(url, decode_responses=True)

    async def ping(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception:
            return False

    async def set_json(
        self, key: str, value: dict[str, Any], ttl_seconds: int | None = None
    ) -> None:
        serialized = json.dumps(value, default=str)
        if ttl_seconds is not None:
            await self._client.set(key, serialized, ex=ttl_seconds)
        else:
            await self._client.set(key, serialized)

    async def get_json(self, key: str) -> dict[str, Any] | None:
        raw = await self._client.get(key)
        if raw is None:
            return None
        parsed: dict[str, Any] = json.loads(raw)
        return parsed

    async def delete(self, key: str) -> None:
        await self._client.delete(key)

    async def xadd(self, stream: str, fields: dict[str, str], maxlen: int = 10000) -> str:
        entry_id: str = await self._client.xadd(
            stream,
            fields,  # type: ignore[arg-type]
            maxlen=maxlen,
            approximate=True,
        )
        return entry_id

    async def xrange(
        self, stream: str, start: str = "-", count: int = 100
    ) -> list[tuple[str, dict[str, str]]]:
        entries = await self._client.xrange(stream, min=start, max="+", count=count)
        return [(str(eid), dict(data)) for eid, data in entries]

    async def xread_next(
        self,
        stream: str,
        last_id: str,
        block_ms: int = 1000,
        count: int = 50,
    ) -> list[tuple[str, dict[str, str]]]:
        result = await self._client.xread({stream: last_id}, count=count, block=block_ms)
        if not result:
            return []
        _, entries = result[0]
        return [(str(eid), dict(data)) for eid, data in entries]

    async def close(self) -> None:
        await self._client.aclose()


class InMemoryRedisBackend:
    """In-memory async Redis-compatible backend for deterministic tests and offline runs."""

    def __init__(self) -> None:
        self._kv: dict[str, tuple[str, float | None]] = {}
        self._streams: dict[str, deque[tuple[str, dict[str, str]]]] = defaultdict(deque)
        self._seq: dict[str, int] = defaultdict(int)
        self._events: dict[str, asyncio.Event] = defaultdict(asyncio.Event)

    async def ping(self) -> bool:
        return True

    async def set_json(
        self, key: str, value: dict[str, Any], ttl_seconds: int | None = None
    ) -> None:
        expires_at = time.monotonic() + ttl_seconds if ttl_seconds is not None else None
        self._kv[key] = (json.dumps(value, default=str), expires_at)

    async def get_json(self, key: str) -> dict[str, Any] | None:
        item = self._kv.get(key)
        if item is None:
            return None
        raw, expires_at = item
        if expires_at is not None and time.monotonic() > expires_at:
            self._kv.pop(key, None)
            return None
        parsed: dict[str, Any] = json.loads(raw)
        return parsed

    async def delete(self, key: str) -> None:
        self._kv.pop(key, None)

    async def xadd(self, stream: str, fields: dict[str, str], maxlen: int = 10000) -> str:
        self._seq[stream] += 1
        entry_id = f"{int(time.time() * 1000)}-{self._seq[stream]}"
        q = self._streams[stream]
        q.append((entry_id, dict(fields)))
        while len(q) > maxlen:
            q.popleft()
        ev = self._events[stream]
        ev.set()
        self._events[stream] = asyncio.Event()
        return entry_id

    async def xrange(
        self, stream: str, start: str = "-", count: int = 100
    ) -> list[tuple[str, dict[str, str]]]:
        entries = list(self._streams.get(stream, ()))
        if start not in {"-", "0", "0-0"}:
            entries = [e for e in entries if e[0] > start]
        return entries[:count]

    async def xread_next(
        self,
        stream: str,
        last_id: str,
        block_ms: int = 1000,
        count: int = 50,
    ) -> list[tuple[str, dict[str, str]]]:
        available = [e for e in self._streams.get(stream, ()) if e[0] > last_id]
        if available:
            return available[:count]
        ev = self._events[stream]
        try:
            await asyncio.wait_for(ev.wait(), timeout=block_ms / 1000.0)
        except TimeoutError:
            return []
        available = [e for e in self._streams.get(stream, ()) if e[0] > last_id]
        return available[:count]

    async def close(self) -> None:
        self._kv.clear()
        self._streams.clear()


_redis_backend: RedisBackend | None = None


def init_redis(
    settings: Settings | None = None, backend: RedisBackend | None = None
) -> RedisBackend:
    """Initialize process-wide Redis backend."""
    global _redis_backend
    if backend is not None:
        _redis_backend = backend
    else:
        cfg = settings or get_settings()
        _redis_backend = RedisClient(cfg.redis_url)
    return _redis_backend


def get_redis() -> RedisBackend:
    """Return initialized Redis backend."""
    if _redis_backend is None:
        return init_redis()
    return _redis_backend


async def close_redis() -> None:
    """Close Redis client on shutdown."""
    global _redis_backend
    if _redis_backend is not None:
        await _redis_backend.close()
    _redis_backend = None
