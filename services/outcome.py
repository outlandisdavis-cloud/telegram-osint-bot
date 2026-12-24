"""Result of an optional keyed provider call.

Callers used to treat every None as "no key", which hid real failures
(bad key, rate limit, network). Outcome keeps those cases distinct.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class Outcome:
    data: Any = None
    status: str = "answered"  # answered | failed | skipped
    reason: str = ""

    @property
    def answered(self) -> bool:
        return self.status == "answered"
