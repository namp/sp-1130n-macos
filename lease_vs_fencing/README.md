# Lease expiry and fencing

This directory is a self-contained teaching demo. It is not part of the
SP-1130N scanner driver, and it does not talk to a scanner, a network, or a
clock on the wall.

A **lease** (some systems say session) is a time-bounded exclusive hold at a
coordinator. `acquire` takes the hold and receives a fencing token. `renew`
pushes that same hold's deadline forward and keeps the token. When the TTL
elapses, the coordinator's current lease is empty, and the next `acquire`
hands the hold to someone else with a new token.

That is the whole effect of expiry. The previous holder still has the token
they were given. The coordinator does not contact the place where side effects
happen, and it does not run a timer thread. The next `acquire`, `renew`, or
`current_lease` call simply compares the deadline with the injected clock.

**Fencing** is a separate check on the external effect itself. Each successful
`acquire` issues a fencing token, a positive integer that only goes up (also
called a sequencer). A fenced sink remembers the highest token it has seen:

- a write whose token is equal or higher is stored
- a write whose token is lower is rejected

The same token can write more than once. One grant covers the holder's later
side effects. Renewal does not bump the token, so those later writes stay
valid for the whole extended TTL.

A client that notices the deadline and stops writing on its own is being
polite. A delayed or buggy client still submits the write. The sink is the
component that can refuse it.

## Two outcomes from one handoff

1. Alice acquires the lease and gets token 1. Her write is stored.
2. The TTL elapses. The coordinator has no current lease. Alice still has token 1.
3. Bob acquires the lease and gets token 2.
4. Bob's write presents token 2 to the sink.
5. Alice writes again with token 1.

`FencedSink` rejects step 5. `UnfencedSink` stores it. Both runs give Alice
token 1 and Bob token 2. The stored writes differ because only the fenced sink
compares tokens.

Bob's `acquire` does not update the sink. Until Bob presents token 2, token 1
is still the highest token the sink has seen, so Alice's write is stored.
Time passing, and a new grant that the sink has not been shown, leave the
sink's record unchanged.

There is a third timeline before any takeover. After Alice's TTL elapses, and
before anyone else presents a token, `FencedSink` still stores her write. The
fence has nothing newer to compare against. The tests fail if that write is
rejected: that rejection would mean expiry was treated as a fence.

```
coordinator                         fenced sink
    |                                    |
    |-- alice acquire, token 1 -------->|  stores alice
    |   TTL elapses                      |
    |   current lease: none              |  token 1 still stored
    |-- bob acquire, token 2             |
    |                                    |  bob presents token 2
    |                                    |  token 1 rejected
```

## Run

From the repository root, with the standard library only:

```bash
python3 -m lease_vs_fencing
python3 -m unittest lease_vs_fencing.test_lease_vs_fencing
```

`python3 -m unittest discover -s lease_vs_fencing -t . -p 'test_*.py'` runs the
same file. These tests are separate from the scanner driver's `make check`.

## Layout

| File | Role |
|---|---|
| `clock.py` | `ManualClock`. Tests expire a lease by calling `advance`. |
| `coordinator.py` | `acquire`, `renew`, TTL expiry, fencing-token counter. |
| `sink.py` | `FencedSink` and `UnfencedSink`. |
| `scenarios.py` | The shared timelines and the text walkthrough. |
| `test_lease_vs_fencing.py` | Locks the distinction in. |
| `__main__.py` | Prints the walkthrough. |

## What the model leaves out

One process, one lease, callers pass the token through. A production sink has
to authenticate tokens so a client cannot invent a higher integer. This demo
trusts the integer it is given so the check stays visible.

The dangerous order is written out on one thread: the old holder's side effect
is submitted after the new holder's token has reached the sink. That is the
same order a delayed holder produces when the calls really do race.
