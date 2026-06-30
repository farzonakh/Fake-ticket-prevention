"""
test_security.py — unit tests for rate limiting and CSRF protection.

Run with:  python -m unittest tests.test_security -v
"""

import unittest

from ticket_system.security import (
    _failed,
    clear_failed,
    get_csrf_token,
    is_rate_limited,
    lockout_expires_in,
    record_failed,
    validate_csrf,
)


# ── Rate limiting tests ───────────────────────────────────────────────────────

class TestRateLimiter(unittest.TestCase):

    def setUp(self):
        """Start each test with a clean slate."""
        _failed.clear()

    def test_new_ip_is_not_limited(self):
        """A brand-new IP address must never be locked out."""
        self.assertFalse(is_rate_limited("1.2.3.4"))

    def test_limited_after_five_failures(self):
        """Five failed attempts must trigger the lockout."""
        for _ in range(5):
            record_failed("10.0.0.1")
        self.assertTrue(is_rate_limited("10.0.0.1"))

    def test_four_failures_not_yet_limited(self):
        """Four failures must NOT lock out — one more attempt still allowed."""
        for _ in range(4):
            record_failed("10.0.0.2")
        self.assertFalse(is_rate_limited("10.0.0.2"))

    def test_clear_resets_lockout(self):
        """After clear_failed(), the IP must be allowed to try again."""
        for _ in range(5):
            record_failed("10.0.0.3")
        self.assertTrue(is_rate_limited("10.0.0.3"))
        clear_failed("10.0.0.3")
        self.assertFalse(is_rate_limited("10.0.0.3"))

    def test_remaining_attempts_decrements(self):
        """record_failed() must return the correct remaining count."""
        remaining = record_failed("10.0.0.4")
        self.assertEqual(remaining, 4)   # 5 - 1 = 4 left
        remaining = record_failed("10.0.0.4")
        self.assertEqual(remaining, 3)

    def test_different_ips_are_independent(self):
        """Locking out one IP must not affect any other IP."""
        for _ in range(5):
            record_failed("10.0.0.5")
        self.assertTrue(is_rate_limited("10.0.0.5"))
        self.assertFalse(is_rate_limited("10.0.0.6"))   # different IP — clean

    def test_lockout_not_active_before_threshold(self):
        """lockout_expires_in() must return 0 when not locked out."""
        record_failed("10.0.0.7")
        self.assertEqual(lockout_expires_in("10.0.0.7"), 0)


# ── CSRF token tests ──────────────────────────────────────────────────────────

class TestCSRF(unittest.TestCase):

    def setUp(self):
        """Create a minimal Flask app so we can use the session."""
        from ticket_system import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False

    def test_token_is_generated(self):
        """get_csrf_token() must return a non-empty string."""
        with self.app.test_request_context("/"):
            from flask import session
            token = get_csrf_token()
            self.assertIsInstance(token, str)
            self.assertTrue(len(token) > 0)

    def test_token_is_64_hex_chars(self):
        """Token must be 32 bytes expressed as 64 hex characters."""
        with self.app.test_request_context("/"):
            token = get_csrf_token()
            self.assertEqual(len(token), 64)
            int(token, 16)   # raises ValueError if not valid hex

    def test_same_session_returns_same_token(self):
        """Calling get_csrf_token() twice in one request must give the same token."""
        with self.app.test_request_context("/"):
            t1 = get_csrf_token()
            t2 = get_csrf_token()
            self.assertEqual(t1, t2)

    def test_validate_correct_token(self):
        """validate_csrf() must return True when token matches session."""
        with self.app.test_request_context("/"):
            token = get_csrf_token()
            self.assertTrue(validate_csrf(token))

    def test_validate_wrong_token(self):
        """validate_csrf() must return False for a wrong token."""
        with self.app.test_request_context("/"):
            get_csrf_token()   # seed the session
            self.assertFalse(validate_csrf("completely-wrong-value"))

    def test_validate_none_token(self):
        """validate_csrf() must return False when None is submitted."""
        with self.app.test_request_context("/"):
            get_csrf_token()
            self.assertFalse(validate_csrf(None))

    def test_validate_empty_token(self):
        """validate_csrf() must return False for an empty string."""
        with self.app.test_request_context("/"):
            get_csrf_token()
            self.assertFalse(validate_csrf(""))


if __name__ == "__main__":
    unittest.main()
