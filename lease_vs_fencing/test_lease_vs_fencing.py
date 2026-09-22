"""Tests that keep lease TTL expiry separate from fencing.

They fail if a fenced sink starts rejecting writes merely because the
coordinator lease has expired, and they fail if an unfenced sink starts
rejecting the stale token after another holder has taken the lease.
"""

from __future__ import annotations

import unittest

from lease_vs_fencing.clock import ManualClock
from lease_vs_fencing.coordinator import (
    Coordinator,
    LeaseError,
    LeaseExpired,
    LeaseHeld,
    LeaseNotHeld,
)
from lease_vs_fencing.scenarios import expiry_alone, render_demo, takeover
from lease_vs_fencing.sink import (
    FencedSink,
    StaleFencingToken,
    UnfencedSink,
)


class CoordinatorTest(unittest.TestCase):
    def test_acquire_renew_expire_and_regrant(self) -> None:
        clock = ManualClock()
        coordinator = Coordinator(ttl=10, clock=clock)

        alice = coordinator.acquire("alice")
        self.assertEqual(alice.token, 1)
        self.assertEqual(alice.expires_at, 10)

        clock.advance(4)
        renewed = coordinator.renew("alice", alice.token)
        # Renewal refreshes the deadline from now and keeps the token.
        self.assertEqual(renewed.token, 1)
        self.assertEqual(renewed.expires_at, 14)
        self.assertEqual(alice.expires_at, 10)
        self.assertEqual(coordinator.current_lease(), renewed)

        clock.advance(10)
        self.assertIsNone(coordinator.current_lease())
        with self.assertRaises(LeaseExpired):
            coordinator.renew("alice", alice.token)

        bob = coordinator.acquire("bob")
        self.assertEqual(bob.token, 2)
        self.assertEqual(coordinator.current_lease(), bob)
        with self.assertRaises(LeaseNotHeld):
            coordinator.renew("alice", alice.token)
        self.assertEqual(coordinator.current_lease(), bob)

        clock.advance(10)
        alice_again = coordinator.acquire("alice")
        self.assertEqual(alice_again.token, 3)
        self.assertGreater(alice_again.token, bob.token)

    def test_acquire_is_exclusive_until_the_ttl(self) -> None:
        clock = ManualClock()
        coordinator = Coordinator(ttl=10, clock=clock)
        coordinator.acquire("alice")

        with self.assertRaises(LeaseHeld):
            coordinator.acquire("bob")
        with self.assertRaises(LeaseHeld):
            coordinator.acquire("alice")

        clock.advance(9)
        still_alice = coordinator.current_lease()
        self.assertIsNotNone(still_alice)
        assert still_alice is not None
        self.assertEqual(still_alice.holder, "alice")
        clock.advance(1)
        self.assertIsNone(coordinator.current_lease())
        bob = coordinator.acquire("bob")
        self.assertEqual(bob.holder, "bob")

    def test_renew_rejects_a_mismatched_token_without_extending(self) -> None:
        clock = ManualClock()
        coordinator = Coordinator(ttl=10, clock=clock)
        alice = coordinator.acquire("alice")

        with self.assertRaises(LeaseNotHeld):
            coordinator.renew("alice", alice.token + 1)
        with self.assertRaises(LeaseNotHeld):
            coordinator.renew("bob", alice.token)

        current = coordinator.current_lease()
        self.assertIsNotNone(current)
        assert current is not None
        self.assertEqual(current.expires_at, alice.expires_at)


class SinkTest(unittest.TestCase):
    def test_fenced_sink_allows_the_same_token_and_rejects_an_older_one(self) -> None:
        sink = FencedSink()
        self.assertTrue(sink.enforces_fencing)
        sink.write(1, "a")
        sink.write(1, "a2")
        sink.write(3, "c")
        with self.assertRaises(StaleFencingToken) as caught:
            sink.write(2, "b")
        self.assertEqual(caught.exception.token, 2)
        self.assertEqual(caught.exception.highest, 3)
        self.assertEqual(
            [write.value for write in sink.accepted_writes()],
            ["a", "a2", "c"],
        )
        self.assertEqual(sink.highest_token, 3)
        self.assertFalse(issubclass(StaleFencingToken, LeaseError))

    def test_unfenced_sink_stores_every_write_and_has_no_high_water_mark(self) -> None:
        sink = UnfencedSink()
        self.assertFalse(sink.enforces_fencing)
        sink.write(2, "newer")
        sink.write(1, "older")
        self.assertIsNone(sink.highest_token)
        self.assertEqual(
            [(write.token, write.value) for write in sink.accepted_writes()],
            [(2, "newer"), (1, "older")],
        )


class ExpiryIsNotFencingTest(unittest.TestCase):
    def test_ttl_expiry_does_not_fence(self) -> None:
        """A fenced sink must still accept the old token after the TTL.

        If this fails, lease expiry was treated as a fence.
        """

        clock = ManualClock()
        coordinator = Coordinator(ttl=10, clock=clock)
        sink = FencedSink()
        alice = coordinator.acquire("alice")
        sink.write(alice.token, "before")

        clock.advance(10)
        self.assertIsNone(coordinator.current_lease())
        with self.assertRaises(LeaseExpired):
            coordinator.renew(alice.holder, alice.token)

        sink.write(alice.token, "after-expiry")
        self.assertEqual(
            [write.value for write in sink.accepted_writes()],
            ["before", "after-expiry"],
        )
        self.assertEqual(sink.highest_token, alice.token)

    def test_new_lease_does_not_fence_until_the_sink_observes_the_token(self) -> None:
        clock = ManualClock()
        coordinator = Coordinator(ttl=10, clock=clock)
        sink = FencedSink()
        alice = coordinator.acquire("alice")
        sink.write(alice.token, "alice:first")

        clock.advance(10)
        bob = coordinator.acquire("bob")
        current = coordinator.current_lease()
        self.assertIsNotNone(current)
        assert current is not None
        self.assertEqual(current.holder, "bob")
        self.assertGreater(bob.token, alice.token)

        # Bob owns the lease at the coordinator, but the sink has not seen
        # token 2. Alice's original token is still the high-water mark.
        sink.write(alice.token, "before-check-in")
        sink.write(bob.token, "bob:claimed")
        with self.assertRaises(StaleFencingToken):
            sink.write(alice.token, "alice:stale")

        self.assertEqual(
            [write.value for write in sink.accepted_writes()],
            ["alice:first", "before-check-in", "bob:claimed"],
        )

    def test_fenced_takeover_rejects_the_stale_write(self) -> None:
        report = takeover(FencedSink())
        self.assertIsNone(report.gap_holder)
        self.assertEqual(report.coordinator_holder, "bob")
        self.assertGreater(report.bob_token, report.alice_token)
        self.assertEqual(report.rejection_type, "StaleFencingToken")
        self.assertEqual(report.accepted_values, ("alice:first", "bob:claimed"))
        self.assertEqual(report.accepted_tokens, (report.alice_token, report.bob_token))
        self.assertEqual(report.highest_token, report.bob_token)
        self.assertTrue(any("sink rejects" in step for step in report.steps))

    def test_unfenced_takeover_stores_the_stale_write(self) -> None:
        """Same lease handoff. Without a token check, the stale write lands.

        If this fails, the unfenced sink started treating expiry or the new
        grant as a fence.
        """

        report = takeover(UnfencedSink())
        self.assertIsNone(report.gap_holder)
        self.assertEqual(report.coordinator_holder, "bob")
        self.assertGreater(report.bob_token, report.alice_token)
        self.assertIsNone(report.rejection_type)
        self.assertEqual(
            report.accepted_values,
            ("alice:first", "bob:claimed", "alice:stale"),
        )
        self.assertEqual(
            report.accepted_tokens,
            (report.alice_token, report.bob_token, report.alice_token),
        )
        self.assertIsNone(report.highest_token)

    def test_only_the_sink_policy_differs_across_the_two_takeovers(self) -> None:
        fenced = takeover(FencedSink())
        unfenced = takeover(UnfencedSink())
        self.assertEqual(fenced.alice_token, unfenced.alice_token)
        self.assertEqual(fenced.bob_token, unfenced.bob_token)
        self.assertEqual(fenced.gap_holder, unfenced.gap_holder)
        self.assertEqual(fenced.coordinator_holder, unfenced.coordinator_holder)
        self.assertNotEqual(fenced.accepted_values, unfenced.accepted_values)
        self.assertNotEqual(fenced.rejection_type, unfenced.rejection_type)

    def test_expiry_alone_story_matches_the_fenced_sink(self) -> None:
        report = expiry_alone()
        self.assertEqual(report.token, 1)
        self.assertIsNone(report.coordinator_holder)
        self.assertTrue(report.renew_rejected)
        self.assertEqual(report.accepted_values, ("before", "after-expiry"))
        self.assertTrue(any("after-expiry" in step for step in report.steps))

    def test_demo_text_shows_the_accept_and_the_reject(self) -> None:
        text = render_demo()
        self.assertIn("value='after-expiry'", text)
        self.assertIn("sink rejects token=1 value='alice:stale'", text)
        self.assertIn("sink accepts token=1 value='alice:stale'", text)
        self.assertIn("only the fenced sink compares tokens", text)


if __name__ == "__main__":
    unittest.main()
