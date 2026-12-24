"""One shared aiohttp session for every outbound OSINT request, with per-host
throttling, bounded retries and health accounting.

client(headers=..., timeout=...) keeps the old call sites working: the headers
and timeout become per-request defaults on the shared session instead of a new
session per call.

fetch_json()/fetch_text() are the preferred entry points: they throttle per
host, retry 429/502/503 once with Retry-After or a short backoff, decode, and
record success/failure in services.sources so /sources can report the truth.
"""
from __future__ import annotations

import asyncio
import json
import logging
import urllib.parse
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import aiohttp

from services import sources

LOG = logging.getLogger("httpc")

_ANSWERED = frozenset({200, 203, 204, 404})

DEFAULT_RPS = 6.0
# Provider-specific politeness (requests/second). Keyless APIs punish bursts.
_PROVIDER_RPS: dict[str, float] = {
    "rdap.org": 2.0,
    "internetdb.shodan.io": 2.0,
    "api.shodan.io": 1.0,
    "api.hunter.io": 2.0,
    "apilayer.net": 2.0,
    "blockchain.info": 1.0,
    "mempool.space": 2.0,
    "lookup.binlist.net": 1.0,
    "haveibeenpwned.com": 1.0,
    "api.github.com": 2.0,
    "urlscan.io": 2.0,
    "api.gravatar.com": 3.0,
    "www.gravatar.com": 3.0,
    "t.me": 4.0,
}

_next_at: dict[str, float] = {}
_session: aiohttp.ClientSession | None = None


def _shared() -> aiohttp.ClientSession:
    global _session
    if _session is None or _session.closed:
        _session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20))
    return _session


def host_of(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower()


async def _throttle(host: str) -> None:
    if not host:
        return
    rps = _PROVIDER_RPS.get(host, DEFAULT_RPS)
    loop = asyncio.get_running_loop()
    now = loop.time()
    wait = _next_at.get(host, 0.0) - now
    if wait > 0:
        await asyncio.sleep(min(wait, 3.0))
        now = loop.time()
    _next_at[host] = max(_next_at.get(host, 0.0), now) + 1.0 / rps


async def _request_text(
    url: str,
    *,
    headers: dict | None = None,
    timeout: float = 15.0,
    tries: int = 2,
) -> str | None:
    host = host_of(url)
    for attempt in range(max(1, tries)):
        await _throttle(host)
        try:
            async with _shared().get(
                url,
                headers=dict(headers or {}),
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as resp:
                if resp.status in (200, 203):
                    body = await resp.text()
                    sources.record_ok(host)
                    return body
                if resp.status == 404:
                    # Provider answered: the target simply has no record.
                    sources.record_ok(host)
                    return None
                retryable = resp.status in (429, 500, 502, 503, 504)
                sources.record_error(
                    host,
                    "rate_limited" if resp.status == 429 else "unavailable",
                    f"HTTP {resp.status}",
                )
                if retryable and attempt + 1 < max(1, tries):
                    delay = 0.8 * (attempt + 1)
                    retry_after = resp.headers.get("Retry-After", "")
                    if retry_after:
                        try:
                            delay = min(float(retry_after), 5.0)
                        except ValueError:
                            pass
                    LOG.debug("retrying %s in %.1fs (HTTP %s)", host, delay, resp.status)
                    await asyncio.sleep(delay)
                    continue
                LOG.debug("GET %s -> HTTP %s", url.split("?")[0], resp.status)
                return None
        except Exception as e:  # network/DNS/TLS/timeout
            sources.record_error(host, "network", str(e))
            if attempt + 1 < max(1, tries):
                await asyncio.sleep(0.8 * (attempt + 1))
                continue
            LOG.debug("GET %s failed: %s", url.split("?")[0], e)
            return None
    return None


async def fetch_text(
    url: str,
    *,
    headers: dict | None = None,
    timeout: float = 15.0,
    tries: int = 2,
) -> str | None:
    return await _request_text(url, headers=headers, timeout=timeout, tries=tries)


async def fetch_json(
    url: str,
    *,
    headers: dict | None = None,
    timeout: float = 15.0,
    tries: int = 2,
) -> Any | None:
    body = await _request_text(url, headers=headers, timeout=timeout, tries=tries)
    if body is None:
        return None
    try:
        return json.loads(body)
    except ValueError:
        sources.record_error(host_of(url), "http", "invalid JSON")
        LOG.debug("bad JSON from %s", host_of(url))
        return None


def _record_status(url: str, status: int) -> None:
    host = host_of(url)
    if status in _ANSWERED:
        sources.record_ok(host)
        return
    sources.record_error(
        host,
        "rate_limited" if status == 429 else "unavailable",
        f"HTTP {status}",
    )


class _TrackedRequest:
    """Wrap aiohttp's request context so /sources sees client() traffic too."""

    def __init__(self, inner, url: str):
        self._inner = inner
        self._url = url

    async def __aenter__(self):
        try:
            resp = await self._inner.__aenter__()
        except Exception as e:
            sources.record_error(host_of(self._url), "network", str(e))
            raise
        _record_status(self._url, resp.status)
        return resp

    async def __aexit__(self, exc_type, exc, tb):
        return await self._inner.__aexit__(exc_type, exc, tb)


class _Scoped:
    def __init__(self, session: aiohttp.ClientSession, headers, timeout):
        self._session = session
        self._headers = dict(headers or {})
        self._timeout = timeout

    def _merge(self, kwargs: dict) -> dict:
        merged = dict(kwargs)
        merged["headers"] = {**self._headers, **(kwargs.get("headers") or {})}
        if self._timeout is not None:
            merged.setdefault("timeout", self._timeout)
        return merged

    def get(self, url: str, **kwargs):
        return _TrackedRequest(self._session.get(url, **self._merge(kwargs)), url)

    def post(self, url: str, **kwargs):
        return _TrackedRequest(self._session.post(url, **self._merge(kwargs)), url)


@asynccontextmanager
async def client(headers=None, timeout=None) -> AsyncIterator[_Scoped]:
    yield _Scoped(_shared(), headers, timeout)


async def close() -> None:
    global _session
    if _session is not None and not _session.closed:
        await _session.close()
    _session = None
