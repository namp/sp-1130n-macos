"""Teaching demo: a lease TTL and a fencing token do different jobs.

A coordinator lease is a time-bounded exclusive hold. When its TTL elapses,
the coordinator will grant the hold to someone else. That does not, by itself,
stop the previous holder from performing a side effect.

Fencing is the check an external effect sink applies to a monotonically
increasing token issued with each grant. The sink rejects a write whose token
is older than one it has already observed.
"""

from lease_vs_fencing.clock import ManualClock
from lease_vs_fencing.coordinator import (
    Coordinator,
    Lease,
    LeaseError,
    LeaseExpired,
    LeaseHeld,
    LeaseNotHeld,
)
from lease_vs_fencing.sink import (
    AcceptedWrite,
    EffectSink,
    FencedSink,
    StaleFencingToken,
    UnfencedSink,
)

__all__ = [
    "AcceptedWrite",
    "Coordinator",
    "EffectSink",
    "FencedSink",
    "Lease",
    "LeaseError",
    "LeaseExpired",
    "LeaseHeld",
    "LeaseNotHeld",
    "ManualClock",
    "StaleFencingToken",
    "UnfencedSink",
]
