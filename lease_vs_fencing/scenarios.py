"""The two timelines the demo and the tests share.

Both timelines let the first holder's lease expire and then let that holder
submit another write with the original token. They do not ask the coordinator
whether the lease is still valid before writing. The sink's own rule is what
differs.
"""

from __future__ import annotations

from dataclasses import dataclass

from lease_vs_fencing.clock import ManualClock
from lease_vs_fencing.coordinator import Coordinator, LeaseError
from lease_vs_fencing.sink import EffectSink, FencedSink, StaleFencingToken, UnfencedSink


@dataclass(frozen=True)
class ExpiryReport:
    """TTL elapsed, no second holder. The fenced sink still stored the write."""

    steps: tuple[str, ...]
    token: int
    coordinator_holder: str | None
    renew_rejected: bool
    accepted_values: tuple[str, ...]


@dataclass(frozen=True)
class TakeoverReport:
    """First holder expired, second holder granted, first holder wrote again."""

    steps: tuple[str, ...]
    alice_token: int
    bob_token: int
    gap_holder: str | None
    coordinator_holder: str | None
    rejection_type: str | None
    accepted_values: tuple[str, ...]
    accepted_tokens: tuple[int, ...]
    highest_token: int | None


def expiry_alone(*, ttl: float = 10.0) -> ExpiryReport:
    """Show that a fenced sink still accepts the old token after TTL expiry.

    No newer token is presented. The high-water mark therefore stays on the
    original grant, and the write after the deadline is stored.
    """

    clock = ManualClock()
    coordinator = Coordinator(ttl=ttl, clock=clock)
    sink = FencedSink()
    steps: list[str] = []

    def note(text: str) -> None:
        steps.append(f"t={clock.now():g}  {text}")

    alice = coordinator.acquire("alice")
    note(
        f"alice acquires lease token={alice.token} expires_at={alice.expires_at:g}"
    )
    sink.write(alice.token, "before")
    note(f"sink accepts token={alice.token} value='before'")

    clock.advance(ttl)
    current = coordinator.current_lease()
    note("coordinator current lease: " + _holder_name(current.holder if current else None))
    note(
        f"alice still holds token={alice.token} expires_at={alice.expires_at:g} locally"
    )

    renew_rejected = False
    try:
        coordinator.renew(alice.holder, alice.token)
    except LeaseError as exc:
        renew_rejected = True
        note(f"alice renew raises {type(exc).__name__}: {exc}")
    else:
        note("alice renew succeeded")

    # The sink call does not consult the coordinator. Expiry is not an input.
    sink.write(alice.token, "after-expiry")
    note(f"sink accepts token={alice.token} value='after-expiry'")
    note("the coordinator hold is gone, and the sink stored the write")

    current = coordinator.current_lease()
    return ExpiryReport(
        steps=tuple(steps),
        token=alice.token,
        coordinator_holder=None if current is None else current.holder,
        renew_rejected=renew_rejected,
        accepted_values=tuple(write.value for write in sink.accepted_writes()),
    )


def takeover(sink: EffectSink, *, ttl: float = 10.0) -> TakeoverReport:
    """Expire Alice, grant Bob a new token, then let Alice write again.

    Bob's write is what presents the new token to the sink. Alice's later
    write uses the token from her original grant. This function does not
    branch on the sink's fencing mode; it records whether the sink rejected.
    """

    if not isinstance(sink, EffectSink):
        raise TypeError("sink must be an EffectSink")

    clock = ManualClock()
    coordinator = Coordinator(ttl=ttl, clock=clock)
    steps: list[str] = []

    def note(text: str) -> None:
        steps.append(f"t={clock.now():g}  {text}")

    alice = coordinator.acquire("alice")
    note(
        f"alice acquires lease token={alice.token} expires_at={alice.expires_at:g}"
    )
    sink.write(alice.token, "alice:first")
    note(f"sink accepts token={alice.token} value='alice:first'")

    clock.advance(ttl)
    gap = coordinator.current_lease()
    note("coordinator current lease: " + _holder_name(None if gap is None else gap.holder))
    note(f"alice still holds token={alice.token} locally")

    bob = coordinator.acquire("bob")
    note(f"bob acquires lease token={bob.token} expires_at={bob.expires_at:g}")
    sink.write(bob.token, "bob:claimed")
    note(f"sink accepts token={bob.token} value='bob:claimed'")

    rejection_type: str | None = None
    try:
        # Alice does not renew and does not look up the current lease.
        sink.write(alice.token, "alice:stale")
    except (StaleFencingToken, LeaseError) as exc:
        rejection_type = type(exc).__name__
        note(
            f"sink rejects token={alice.token} value='alice:stale': "
            f"{rejection_type}: {exc}"
        )
    else:
        note(f"sink accepts token={alice.token} value='alice:stale'")

    current = coordinator.current_lease()
    accepted = sink.accepted_writes()
    return TakeoverReport(
        steps=tuple(steps),
        alice_token=alice.token,
        bob_token=bob.token,
        gap_holder=None if gap is None else gap.holder,
        coordinator_holder=None if current is None else current.holder,
        rejection_type=rejection_type,
        accepted_values=tuple(write.value for write in accepted),
        accepted_tokens=tuple(write.token for write in accepted),
        highest_token=sink.highest_token,
    )


def render_demo() -> str:
    """Plain-text walkthrough of expiry alone, then both sink modes."""

    sections = [
        (
            "1. The TTL elapses. The fenced sink has not seen a newer token, "
            "so it still stores the write.",
            expiry_alone().steps,
        ),
        (
            "2. A new holder presents a new token. The fenced sink then rejects "
            "the previous holder's token.",
            takeover(FencedSink()).steps,
        ),
        (
            "3. The same takeover, against a sink that does not check tokens. "
            "The previous holder's write is stored.",
            takeover(UnfencedSink()).steps,
        ),
    ]
    lines: list[str] = []
    for title, steps in sections:
        lines.append(title)
        lines.append("")
        lines.extend(steps)
        lines.append("")
    lines.append(
        "Sections 2 and 3 grant the same tokens to the same holders. "
        "The stored writes differ because only the fenced sink compares tokens."
    )
    return "\n".join(lines) + "\n"


def _holder_name(holder: str | None) -> str:
    return "none" if holder is None else holder
