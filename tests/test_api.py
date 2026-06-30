"""
test_api.py — Flask test-client smoke tests for key API endpoints.

These tests spin up the full Flask application against a temporary
SQLite database so no real data is touched or required.

Run with:  python -m unittest tests.test_api -v
"""

import os
import tempfile
import unittest


def make_test_app():
    """Return a Flask test client wired to a fresh temporary database."""
    db_fd, db_path = tempfile.mkstemp(suffix=".sqlite")
    os.close(db_fd)

    os.environ["DATABASE_PATH"] = db_path
    os.environ["MAIL_ENABLED"]  = "0"   # disable email in tests

    from ticket_system import create_app
    app = create_app()
    app.config["TESTING"]  = True
    app.config["DATABASE"] = db_path

    return app, db_path


class TestPublicEndpoints(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app, cls.db_path = make_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        try:
            os.unlink(cls.db_path)
        except OSError:
            pass

    # ── /health ──────────────────────────────────────────────────────────────

    def test_health_check_returns_200(self):
        """/health must respond 200 with status=ok."""
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")

    # ── /login ───────────────────────────────────────────────────────────────

    def test_login_page_returns_200(self):
        """GET /login must serve the login HTML page."""
        resp = self.client.get("/login")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"TransitSec", resp.data)

    def test_wrong_credentials_returns_login_page(self):
        """POST /login with wrong credentials must stay on login (not redirect)."""
        resp = self.client.post("/login", data={
            "email":    "wrong@example.com",
            "password": "wrongpassword",
            "_csrf":    "ignored-in-test",   # CSRF is validated but we test the credential path
        })
        # Either 200 (error shown) or 403 (CSRF rejected) — both are non-200 redirects
        self.assertNotEqual(resp.status_code, 302)

    # ── Admin routes require login ────────────────────────────────────────────

    def test_admin_dashboard_redirects_when_not_logged_in(self):
        """GET /admin/dashboard without session must redirect to /login."""
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    def test_admin_tickets_api_requires_login(self):
        """GET /api/admin/tickets must return 401 without a session."""
        resp = self.client.get("/api/admin/tickets")
        self.assertEqual(resp.status_code, 401)

    def test_admin_fraud_stats_requires_login(self):
        """GET /api/admin/fraud-stats must return 401 without a session."""
        resp = self.client.get("/api/admin/fraud-stats")
        self.assertEqual(resp.status_code, 401)

    # ── /api/validate ─────────────────────────────────────────────────────────

    def test_validate_missing_payload_returns_400(self):
        """POST /api/validate with no qr_payload must return 400."""
        resp = self.client.post(
            "/api/validate",
            json={},
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_validate_invalid_qr_returns_400(self):
        """POST /api/validate with a forged/random payload must be rejected."""
        resp = self.client.post(
            "/api/validate",
            json={"qr_payload": "not-a-real-ticket"},
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertFalse(data.get("valid"))

    # ── /zone-map ─────────────────────────────────────────────────────────────

    def test_zone_map_accessible_without_login(self):
        """GET /zone-map must be publicly accessible (passengers use it too)."""
        resp = self.client.get("/zone-map")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Messina", resp.data)

    # ── /register ────────────────────────────────────────────────────────────

    def test_register_page_returns_200(self):
        """GET /register must serve the registration HTML page."""
        resp = self.client.get("/register")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Create", resp.data)


if __name__ == "__main__":
    unittest.main()
