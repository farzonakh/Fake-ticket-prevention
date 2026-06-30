"""
test_journey_cap.py — unit tests for the daily journey cap logic.

The journey cap works like London Oyster's daily cap:
  - The first DAILY_TRIP_CAP boardings per passenger per UTC day are tracked.
  - After the cap is exceeded, the passenger can still board (soft cap) but a
    cap_exceeded fraud event is logged for the security team to review.
  - Counts reset at UTC midnight because cap_date stores YYYY-MM-DD.
  - Counts per passenger are independent — one heavy user doesn't affect another.

All cap logic is reproduced here without Flask/SQLite, using an in-memory
dict to simulate the journey_caps table. Pattern mirrors test_dynamic_qr.py.

Run with:  python -m unittest tests.test_journey_cap -v
"""

import unittest
from collections import defaultdict
from datetime import date


# ── In-memory simulation of journey_caps table ────────────────────────────────

DAILY_TRIP_CAP = 3

# Simulated DB: (passenger_id, cap_date) -> trip_count
_caps: dict = {}


def reset_caps():
    _caps.clear()


def get_daily_trip_count(passenger_id: int, today: str | None = None) -> int:
    """Return trips taken by passenger_id on today (YYYY-MM-DD)."""
    if not passenger_id:
        return 0
    cap_date = today or str(date.today())
    return _caps.get((passenger_id, cap_date), 0)


def increment_daily_trip_count(passenger_id: int, today: str | None = None) -> int:
    """Increment and return the new trip count for passenger_id on today."""
    if not passenger_id:
        return 0
    cap_date = today or str(date.today())
    key = (passenger_id, cap_date)
    _caps[key] = _caps.get(key, 0) + 1
    return _caps[key]


def should_log_cap_exceeded(passenger_id: int, new_trip_count: int) -> bool:
    """True if the cap has been exceeded (matches validate_ticket() condition)."""
    return new_trip_count > DAILY_TRIP_CAP


def build_cap_exceeded_event(passenger_id: int, new_trip_count: int, cap_date: str) -> dict:
    """Build the fraud event dict the way validate_ticket() does."""
    return {
        "event_type": "cap_exceeded",
        "severity": "medium",
        "evidence": {
            "passenger_id": passenger_id,
            "daily_cap": DAILY_TRIP_CAP,
            "trips_today": new_trip_count,
            "cap_date": cap_date,
        },
    }


# ── Test cases ────────────────────────────────────────────────────────────────

class TestJourneyCapCounting(unittest.TestCase):

    def setUp(self):
        reset_caps()

    def test_first_trip_returns_count_of_one(self):
        count = increment_daily_trip_count(1)
        self.assertEqual(count, 1)

    def test_each_increment_increases_count(self):
        for expected in range(1, 6):
            count = increment_daily_trip_count(42)
            self.assertEqual(count, expected)

    def test_get_count_before_any_trip_is_zero(self):
        self.assertEqual(get_daily_trip_count(99), 0)

    def test_get_count_matches_increment_count(self):
        increment_daily_trip_count(7)
        increment_daily_trip_count(7)
        self.assertEqual(get_daily_trip_count(7), 2)

    def test_counts_reset_on_new_date(self):
        """A count on one date must not affect a different date."""
        increment_daily_trip_count(1, today="2026-06-22")
        increment_daily_trip_count(1, today="2026-06-22")
        # New UTC day — count starts at zero
        count = get_daily_trip_count(1, today="2026-06-23")
        self.assertEqual(count, 0)

    def test_counts_are_independent_per_passenger(self):
        """Different passengers have completely separate counts."""
        for _ in range(5):
            increment_daily_trip_count(1)
        # Passenger 2 hasn't boarded at all
        self.assertEqual(get_daily_trip_count(2), 0)

    def test_none_passenger_id_returns_zero_and_does_not_crash(self):
        count = increment_daily_trip_count(None)
        self.assertEqual(count, 0)
        count = get_daily_trip_count(None)
        self.assertEqual(count, 0)


class TestJourneyCapThreshold(unittest.TestCase):

    def setUp(self):
        reset_caps()

    def test_cap_not_exceeded_below_limit(self):
        for _ in range(DAILY_TRIP_CAP):
            count = increment_daily_trip_count(1)
        self.assertFalse(should_log_cap_exceeded(1, count))

    def test_cap_exceeded_on_trip_after_limit(self):
        for _ in range(DAILY_TRIP_CAP + 1):
            count = increment_daily_trip_count(1)
        self.assertTrue(should_log_cap_exceeded(1, count))

    def test_exactly_at_cap_is_not_exceeded(self):
        """Trip #3 with a cap of 3 is still within limit (> not >=)."""
        count = DAILY_TRIP_CAP
        self.assertFalse(should_log_cap_exceeded(1, count))

    def test_one_over_cap_is_exceeded(self):
        count = DAILY_TRIP_CAP + 1
        self.assertTrue(should_log_cap_exceeded(1, count))

    def test_all_trips_within_cap_never_trigger_event(self):
        exceeded_any = False
        for _ in range(DAILY_TRIP_CAP):
            count = increment_daily_trip_count(10)
            if should_log_cap_exceeded(10, count):
                exceeded_any = True
        self.assertFalse(exceeded_any)

    def test_trip_after_cap_triggers_event(self):
        # Burn through the cap
        for _ in range(DAILY_TRIP_CAP):
            increment_daily_trip_count(10)
        # One extra trip
        count = increment_daily_trip_count(10)
        self.assertTrue(should_log_cap_exceeded(10, count))


class TestCapExceededFraudEvent(unittest.TestCase):

    def test_event_type_is_cap_exceeded(self):
        event = build_cap_exceeded_event(1, DAILY_TRIP_CAP + 1, "2026-06-23")
        self.assertEqual(event["event_type"], "cap_exceeded")

    def test_severity_is_medium(self):
        event = build_cap_exceeded_event(1, DAILY_TRIP_CAP + 1, "2026-06-23")
        self.assertEqual(event["severity"], "medium")

    def test_evidence_contains_trips_today(self):
        trip_count = DAILY_TRIP_CAP + 2
        event = build_cap_exceeded_event(1, trip_count, "2026-06-23")
        self.assertEqual(event["evidence"]["trips_today"], trip_count)

    def test_evidence_contains_daily_cap(self):
        event = build_cap_exceeded_event(1, DAILY_TRIP_CAP + 1, "2026-06-23")
        self.assertEqual(event["evidence"]["daily_cap"], DAILY_TRIP_CAP)

    def test_evidence_contains_cap_date(self):
        event = build_cap_exceeded_event(1, DAILY_TRIP_CAP + 1, "2026-06-23")
        self.assertEqual(event["evidence"]["cap_date"], "2026-06-23")


if __name__ == "__main__":
    unittest.main()
