"""Content and timing similarity between users — extra signals for /similar.

Chat co-membership alone is noisy: in a large group everyone "shares" a chat
with everyone. Two accounts run by the same person (or a coordinated pair)
tend to write about the same things and post at the same hours of the day.

All functions here are pure and offline: the handler fetches rows, these score
them. TF cosine over token counts + a histogram overlap on posting hours.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime

TOKEN_RE = re.compile(r"[#@+]?[A-Za-zА-Яа-я0-9_]{2,30}")

# Very common words that carry no signal for "same author".
STOPWORDS = frozenset(
    """
    the and for that with this from have has had not are was were you your his her
    she him they them their there here what when who how why all any can will just
    but too very also into about after before over under out off own same than then
    это этот эта эти как так что чтобы для при над под или если когда где есть был
    была были быть него неё они она оно мне мной тебя вы вас мы нас
    """.split()
)


def tokens(text: str | None) -> list[str]:
    return [t.lower() for t in TOKEN_RE.findall(text or "") if t.lower() not in STOPWORDS]


def term_counts(texts) -> Counter:
    counts: Counter = Counter()
    for text in texts:
        counts.update(tokens(text))
    return counts


def cosine(a: Counter, b: Counter) -> float | None:
    """Cosine similarity of two term-frequency vectors (None if either is empty)."""
    if not a or not b:
        return None
    common = set(a) & set(b)
    dot = sum(a[t] * b[t] for t in common)
    if not dot:
        return 0.0
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def _hour(ts: str | None) -> int | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts).hour
    except ValueError:
        return None


def hour_histogram(timestamps) -> list[float]:
    """Normalized 24-bucket histogram of posting hours (UTC)."""
    buckets = [0.0] * 24
    for ts in timestamps:
        hour = _hour(ts)
        if hour is not None:
            buckets[hour] += 1.0
    total = sum(buckets)
    return [b / total for b in buckets] if total else buckets


def histogram_overlap(a: list[float], b: list[float]) -> float | None:
    """Histogram intersection of two normalized histograms (0..1)."""
    if not a or not b or sum(a) == 0 or sum(b) == 0:
        return None
    return sum(min(x, y) for x, y in zip(a, b))


def combine(membership: float, content: float | None, timing: float | None) -> float:
    """Weighted blend; weights renormalize when a signal has no data."""
    parts = [(membership, 0.4)]
    if content is not None:
        parts.append((content, 0.4))
    if timing is not None:
        parts.append((timing, 0.2))
    total = sum(weight for _value, weight in parts)
    return sum(value * weight for value, weight in parts) / total if total else 0.0


def percent(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.0f}%"
