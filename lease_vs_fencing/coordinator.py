"""Coordinator-side lease.

`acquire` grants an exclusive hold and a new fencing token. `renew` pushes
the same hold's deadline forward and keeps the token. After the TTL elapses,
`current_lease` is empty and a later `acquire` issues a strictly newer token.

This object never contacts an effect sink. Expiry here is a local fact about
the hold. It does not revoke a write the holder submits somewhere else.
"""

from __future__ import annotations

from dataclasses import dataclass

from lease_vs_fencing.clock import ManualClock


class LeaseError(Exception):
    """The coordinator refused an acquire or renew call."""


class LeaseHeld(LeaseError):
    """An unexpired lease already exists, so `acquire` refused a new grant."""


class LeaseExpired(LeaseError):
    """`renew` failed because the coordinator has no unexpired lease.

    The caller's previous fencing token is still in their hands. A sink that
    has not observed a newer token will still accept a write that carries it.
    """


class LeaseNotHeld(LeaseError):
    """`renew` failed because the holder or token differs from the current lease."""


@dataclass(frozen=True)
class Lease:
    """Snapshot of one grant.

    The coordinator does not update this object when the clock moves. The
    holder keeps whatever snapshot it was given, including after expiry.
    """

    holder: str
    token: int
    expires_at: float

    def is_expired_at(self, now: float) -> bool:
        """True when `now` is at or past the deadline.

        The valid interval is half-open: granted at `expires_at - ttl`,
        expired at `expires_at`.
        """

        return now >= self.expires_at


class Coordinator:
    """Single exclusive lease with a TTL and a fencing-token counter.

    There is no timer thread. The next `acquire`, `renew`, or `current_lease`
    call compares `expires_at` with the injected clock.
    """

    def __init__(self, *, ttl: float, clock: ManualClock) -> None:
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl <= 0:
            raise ValueError("ttl must be a positive number of seconds")
        self._ttl = float(ttl)
        self._clock = clock
        self._lease: Lease | None = None
        self._next_token = 1

    @property
    def ttl(self) -> float:
        return self._ttl

    def current_lease(self) -> Lease | None:
        """The unexpired lease, or None once the TTL has elapsed.

        Returning None does not notify holders and does not update any sink.
        """

        return self._unexpired()

    def acquire(self, holder: str) -> Lease:
        """Grant the lease to `holder` and issue a new fencing token.

        Fails when an unexpired lease exists, including one held by the same
        name. That holder renews instead. A grant after expiry always receives
        a token greater than every token this coordinator has issued.
        """

        self._require_holder(holder)
        held = self._unexpired()
        if held is not None:
            raise LeaseHeld(
                f"lease is held by {held.holder} until t={held.expires_at:g} "
                f"with fencing token {held.token}"
            )
        token = self._next_token
        self._next_token += 1
        lease = Lease(
            holder=holder,
            token=token,
            expires_at=self._clock.now() + self._ttl,
        )
        self._lease = lease
        return lease

    def renew(self, holder: str, token: int) -> Lease:
        """Extend the current lease from now by one TTL.

        The fencing token stays the same. Renewal fails when the lease has
        expired or when `holder` and `token` do not match the current grant.
        A failed renewal does not change the sink.
        """

        self._require_holder(holder)
        held = self._unexpired()
        if held is None:
            raise LeaseExpired(
                "the coordinator has no unexpired lease. "
                "Acquire again to receive a new fencing token. "
                "A sink accepts or rejects writes on its own."
            )
        if held.holder != holder or held.token != token:
            raise LeaseNotHeld(
                f"lease is held by {held.holder} with fencing token {held.token}"
            )
        renewed = Lease(
            holder=held.holder,
            token=held.token,
            expires_at=self._clock.now() + self._ttl,
        )
        self._lease = renewed
        return renewed

    def _unexpired(self) -> Lease | None:
        lease = self._lease
        if lease is None or lease.is_expired_at(self._clock.now()):
            return None
        return lease

    @staticmethod
    def _require_holder(holder: str) -> None:
        if not isinstance(holder, str) or holder.strip() == "":
            raise ValueError("holder must be a non-empty string")
