"""
test_zone_enforcement.py — unit tests for the fare zone enforcement logic.

Zone hierarchy (Messina network):
  ABC zone ticket → permitted on AB and ABC zone scanners   (higher tier)
  AB  zone ticket → permitted on AB scanners ONLY            (lower tier)

A passenger who buys the cheaper AB ticket and tries to board an ABC-zone bus
is committing zone evasion. The system must reject them and log a zone_violation
fraud event. Conversely, a passenger with an ABC ticket must NOT be rejected
when they board an AB-zone bus (they simply bought more than needed).

The zone logic is reproduced here from ticket_service.py without any Flask
dependency, following the same pattern as test_dynamic_qr.py and
test_ticket_hmac.py.

Run with:  python -m unittest tests.test_zone_enforcement -v
"""

import unittest

# ── Zone logic (mirrors ticket_service.py) ────────────────────────────────────

ZONE_PERMITS: dict = {
    "Messina AB zone":  frozenset({"Messina AB zone"}),
    "Messina ABC zone": frozenset({"Messina AB zone", "Messina ABC zone"}),
}

_ALL_ZONE_ROUTES: frozenset = frozenset(ZONE_PERMITS.keys()) | frozenset(
    r for permitted in ZONE_PERMITS.values() for r in permitted
)


def check_zone_access(ticket_route: str, scan_route: str):
    """Return (allowed: bool | None, reason: str | None).

    Three outcomes:
      (True,  None)   — ticket's zone covers the scan route.
      (False, reason) — zone violation; ticket doesn't cover scan route.
      (None,  None)   — neither route is in the zone map; caller should
                        fall back to exact-match route_mismatch logic.
    """
    permitted = ZONE_PERMITS.get(ticket_route)

    if permitted is None:
        return None, None

    if scan_route not in _ALL_ZONE_ROUTES:
        return None, None

    if scan_route in permitted:
        return True, None

    return False, (
        f"Zone violation: your '{ticket_route}' ticket does not cover "
        f"'{scan_route}' service. Please purchase the correct zone ticket."
    )


# ── Test cases ────────────────────────────────────────────────────────────────

class TestZonePermitsStructure(unittest.TestCase):
    """Sanity-check the zone map itself before testing the access logic."""

    def test_ab_zone_ticket_permits_only_ab_scanners(self):
        permitted = ZONE_PERMITS["Messina AB zone"]
        self.assertIn("Messina AB zone", permitted)
        self.assertNotIn("Messina ABC zone", permitted)

    def test_abc_zone_ticket_permits_both_scanner_types(self):
        permitted = ZONE_PERMITS["Messina ABC zone"]
        self.assertIn("Messina AB zone",  permitted)
        self.assertIn("Messina ABC zone", permitted)

    def test_all_zone_routes_contains_every_known_route(self):
        for route in ("Messina AB zone", "Messina ABC zone"):
            self.assertIn(route, _ALL_ZONE_ROUTES)


class TestCheckZoneAccess(unittest.TestCase):
    """Tests for the check_zone_access() helper."""

    # ── ABC ticket (higher tier) ──────────────────────────────────────────────

    def test_abc_ticket_on_abc_scanner_is_allowed(self):
        """ABC ticket on an ABC-zone bus — same zone, must be accepted."""
        allowed, reason = check_zone_access("Messina ABC zone", "Messina ABC zone")
        self.assertTrue(allowed)
        self.assertIsNone(reason)

    def test_abc_ticket_on_ab_scanner_is_allowed(self):
        """ABC ticket on an AB-zone bus — higher tier covers lower zone, must be accepted."""
        allowed, reason = check_zone_access("Messina ABC zone", "Messina AB zone")
        self.assertTrue(allowed)
        self.assertIsNone(reason)

    # ── AB ticket (lower tier) ────────────────────────────────────────────────

    def test_ab_ticket_on_ab_scanner_is_allowed(self):
        """AB ticket on an AB-zone bus — exact match, must be accepted."""
        allowed, reason = check_zone_access("Messina AB zone", "Messina AB zone")
        self.assertTrue(allowed)
        self.assertIsNone(reason)

    def test_ab_ticket_on_abc_scanner_is_zone_violation(self):
        """AB ticket on an ABC-zone bus — zone evasion, must be rejected."""
        allowed, reason = check_zone_access("Messina AB zone", "Messina ABC zone")
        self.assertFalse(allowed)
        self.assertIsNotNone(reason)

    def test_zone_violation_reason_mentions_ticket_route(self):
        """The rejection message must name the passenger's ticket zone."""
        _, reason = check_zone_access("Messina AB zone", "Messina ABC zone")
        self.assertIn("AB zone", reason)

    def test_zone_violation_reason_mentions_scan_route(self):
        """The rejection message must name the bus route being scanned."""
        _, reason = check_zone_access("Messina AB zone", "Messina ABC zone")
        self.assertIn("ABC zone", reason)

    # ── Unknown / custom routes ───────────────────────────────────────────────

    def test_unknown_ticket_route_defers_to_caller(self):
        """A ticket with a custom route not in the zone map returns (None, None).

        This signals validate_ticket() to fall back to the old exact-match
        route_mismatch logic — non-zone routes still work as before.
        """
        allowed, reason = check_zone_access("Custom Express", "Messina AB zone")
        self.assertIsNone(allowed)
        self.assertIsNone(reason)

    def test_unknown_scan_route_defers_to_caller(self):
        """A scanner reporting an unrecognised route also defers to the caller."""
        allowed, reason = check_zone_access("Messina AB zone", "Mystery Bus 99")
        self.assertIsNone(allowed)
        self.assertIsNone(reason)

    def test_both_routes_unknown_defers_to_caller(self):
        """When neither route is in the zone map, defer without an error."""
        allowed, reason = check_zone_access("Line 1", "Line 2")
        self.assertIsNone(allowed)
        self.assertIsNone(reason)

    # ── Symmetry check ────────────────────────────────────────────────────────

    def test_zone_access_is_not_symmetric(self):
        """ABC → AB is allowed; AB → ABC is not. Zone hierarchy is one-directional."""
        abc_on_ab, _ = check_zone_access("Messina ABC zone", "Messina AB zone")
        ab_on_abc, _ = check_zone_access("Messina AB zone", "Messina ABC zone")
        self.assertTrue(abc_on_ab)
        self.assertFalse(ab_on_abc)


if __name__ == "__main__":
    unittest.main()
