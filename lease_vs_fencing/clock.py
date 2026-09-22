"""A clock the demo moves by hand.

Lease TTL is compared against this clock. The demo does not sleep and does
not read the wall clock, so a test can expire a lease in one call.
"""

from __future__ import annotations


class ManualClock:
    """Monotonic clock whose `advance` method is the only way time moves."""

    def __init__(self, start: float = 0.0) -> None:
        if isinstance(start, bool) or not isinstance(start, (int, float)):
            raise TypeError("start must be a real number")
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            raise TypeError("seconds must be a real number")
        if seconds < 0:
            raise ValueError("time only moves forward")
        self._now += float(seconds)
