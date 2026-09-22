"""External effect sink.

A write is a side effect the holder cannot take back by losing a lease. The
fenced sink stores it only when the fencing token is at least as new as every
token already observed. The unfenced sink stores every write and keeps no
high-water mark.

Neither sink reads a coordinator or a clock. A lease expiring somewhere else
is invisible here until a newer token is presented to a fenced sink.
"""

from __future__ import annotations

from dataclasses import dataclass


class StaleFencingToken(Exception):
    """A fenced sink rejected a write because it had already observed a newer token.

    This is not a lease error. The coordinator's TTL is not an input to the sink.
    """

    def __init__(self, token: int, highest: int) -> None:
        self.token = token
        self.highest = highest
        super().__init__(
            f"fencing token {token} is older than {highest}, "
            "which this sink has already observed"
        )


@dataclass(frozen=True)
class AcceptedWrite:
    token: int
    value: str


class EffectSink:
    """Records writes. Subclasses choose whether the token is checked."""

    def __init__(self, *, enforce_fencing: bool) -> None:
        self._enforce_fencing = enforce_fencing
        self._highest: int | None = None
        self._accepted: list[AcceptedWrite] = []

    @property
    def enforces_fencing(self) -> bool:
        return self._enforce_fencing

    @property
    def highest_token(self) -> int | None:
        """Highest fencing token observed, or None if this sink does not fence."""

        return self._highest

    def accepted_writes(self) -> tuple[AcceptedWrite, ...]:
        return tuple(self._accepted)

    def write(self, token: int, value: str) -> None:
        """Store `value` under `token`, or reject a stale token.

        The same token may write more than once: one lease grant covers the
        holder's later side effects. A lower token is rejected only after a
        strictly higher token has been observed, and only when fencing is on.
        """

        if not isinstance(value, str):
            raise TypeError("value must be a string")
        checked = _positive_token(token)
        if self._enforce_fencing:
            if self._highest is not None and checked < self._highest:
                raise StaleFencingToken(checked, self._highest)
            if self._highest is None or checked > self._highest:
                self._highest = checked
        self._accepted.append(AcceptedWrite(checked, value))


class FencedSink(EffectSink):
    """Rejects a token older than the highest token this sink has observed."""

    def __init__(self) -> None:
        super().__init__(enforce_fencing=True)


class UnfencedSink(EffectSink):
    """Stores every write. It has no fencing high-water mark."""

    def __init__(self) -> None:
        super().__init__(enforce_fencing=False)


def _positive_token(token: object) -> int:
    # bool is an int subclass; a True/False token would silently become 1/0.
    if isinstance(token, bool) or not isinstance(token, int) or token < 1:
        raise ValueError("fencing token must be a positive integer")
    return token
