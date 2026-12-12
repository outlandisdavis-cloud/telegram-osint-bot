"""Health tracking for outbound OSINT providers.

Every request that goes through services.httpc lands here, so /sources can
answer the question the bot otherwise hides: "did that source fail, rate-limit
me, or genuinely have no data?" Defaults are process-local and reset on restart.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

_LOCK = threading.Lock()


@dataclass
class HostStat:
    host: str
    calls: int = 0
    errors: int = 0
    rate_limited: int = 0
    last_ok: float | None = None        # wall clock, epoch seconds
    last_error: str = ""
    last_error_at: float | None = None


_STATS: dict[str, HostStat] = {}


def _stat(host: str) -> HostStat:
    stat = _STATS.get(host)
    if stat is None:
        stat = _STATS[host] = HostStat(host=host)
    return stat


def record_ok(host: str) -> None:
    with _LOCK:
        stat = _stat(host)
        stat.calls += 1
        stat.last_ok = time.time()


def record_error(host: str, kind: str, message: str = "") -> None:
    """kind: 'rate_limited' | 'unavailable' | 'http' | 'network'."""
    with _LOCK:
        stat = _stat(host)
        stat.calls += 1
        stat.errors += 1
        if kind == "rate_limited":
            stat.rate_limited += 1
        stat.last_error = f"{kind}: {str(message)[:160]}"
        stat.last_error_at = time.time()


def snapshot() -> list[HostStat]:
    with _LOCK:
        return [HostStat(**vars(s)) for s in sorted(_STATS.values(), key=lambda s: s.host)]


def reset() -> None:
    with _LOCK:
        _STATS.clear()


def status_label(stat: HostStat, now: float | None = None) -> str:
    """One-word health verdict used by /sources."""
    now = time.time() if now is None else now
    if stat.calls == 0:
        return "unused"
    if stat.last_error_at is not None and (stat.last_ok is None or stat.last_error_at > stat.last_ok):
        age = now - stat.last_error_at
        if age < 300:
            return "failing"
        return "last call failed"
    return "ok"
