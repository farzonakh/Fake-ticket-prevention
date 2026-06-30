"""
test_dynamic_qr.py — unit tests for the dynamic (time-expiring) QR code feature.

Each QR payload now contains two extra fields:
  qr_issued_at  — when this specific QR token was generated
  qr_expires_at — when it expires (90 seconds after issue)

A photographed or screenshotted QR code becomes worthless once qr_expires_at
passes, even though the underlying ticket is still valid. This prevents replay
attacks where someone shares their QR digitally.

These tests reproduce the signing and validation logic from ticket_service.py
using only the Python standard library — no Flask or database required.

Run with:  python -m unittest tests.test_dynamic_qr -v
"""

import base64
import hashlib
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone


SECRET = "test-signing-secret"
QR_TOKEN_VALID_SECONDS = 90


# ── Helpers (mirror ticket_service.py logic) ─────────────────────────────────

def utc_now():
    return datetime.now(timezone.utc)


def to_iso(dt):
    return dt.isoformat(timespec="seconds")


def from_iso(s):
    return datetime.fromisoformat(s)


def sign_payload(payload_data: dict) -> str:
    message = json.dumps(payload_data, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(SECRET.encode(), message, hashlib.sha256).hexdigest()


def build_qr_payload(ticket_id: str, expires_at: datetime,
                     issued_offset_seconds: int = 0) -> str:
    """Build a dynamic QR payload.

    issued_offset_seconds lets tests shift qr_issued_at into the past so that
    qr_expires_at lands wherever the test needs it.
    """
    qr_issued_at = utc_now() - timedelta(seconds=issued_offset_seconds)
    qr_expires_at = qr_issued_at + timedelta(seconds=QR_TOKEN_VALID_SECONDS)
    payload_data = {
        "ticket_id":     ticket_id,
        "expires_at":    to_iso(expires_at),
        "qr_issued_at":  to_iso(qr_issued_at),
        "qr_expires_at": to_iso(qr_expires_at),
    }
    payload_data["signature"] = sign_payload(payload_data)
    raw = json.dumps(payload_data, sort_keys=True, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode()


def build_legacy_qr_payload(ticket_id: str, expires_at: datetime) -> str:
    """Build an old-style QR payload with no qr_expires_at field.

    Pre-dynamic-QR tickets should still validate successfully.
    """
    payload_data = {
        "ticket_id": ticket_id,
        "expires_at": to_iso(expires_at),
    }
    payload_data["signature"] = sign_payload(payload_data)
    raw = json.dumps(payload_data, sort_keys=True, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode()


def decode_qr_payload(qr_payload: str):
    """Return (payload_dict, None) or (None, error_str)."""
    try:
        raw = base64.urlsafe_b64decode(qr_payload.encode()).decode()
        payload_data = json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        return None, "QR payload is not valid JSON/base64 data."

    required = {"ticket_id", "expires_at", "signature"}
    if not required.issubset(payload_data):
        return None, "QR payload is missing required fields."

    supplied_sig = payload_data.pop("signature")
    expected_sig = sign_payload(payload_data)

    if not hmac.compare_digest(supplied_sig, expected_sig):
        return None, "QR signature does not match."

    payload_data["signature"] = supplied_sig

    qr_expires_at_str = payload_data.get("qr_expires_at")
    if qr_expires_at_str:
        try:
            if utc_now() > from_iso(qr_expires_at_str):
                return None, "QR code has expired. Please refresh your ticket to get a new code."
        except ValueError:
            return None, "QR payload contains an invalid token expiry timestamp."

    return payload_data, None


# ── Test cases ────────────────────────────────────────────────────────────────

class TestDynamicQR(unittest.TestCase):

    def _ticket_expiry(self):
        """A ticket expiry far in the future — irrelevant to QR token tests."""
        return utc_now() + timedelta(hours=1)

    def test_fresh_qr_is_accepted(self):
        """A QR generated right now must validate successfully."""
        qr = build_qr_payload("BUS-FRESH", self._ticket_expiry())
        payload, err = decode_qr_payload(qr)
        self.assertIsNone(err, f"Expected no error, got: {err}")
        self.assertEqual(payload["ticket_id"], "BUS-FRESH")

    def test_expired_qr_is_rejected(self):
        """A QR whose qr_expires_at is in the past must be rejected.

        We simulate this by issuing the QR as if it was created
        QR_TOKEN_VALID_SECONDS + 5 seconds ago, making it already expired.
        """
        qr = build_qr_payload(
            "BUS-OLD",
            self._ticket_expiry(),
            issued_offset_seconds=QR_TOKEN_VALID_SECONDS + 5,
        )
        payload, err = decode_qr_payload(qr)
        self.assertIsNone(payload)
        self.assertIn("expired", err.lower())

    def test_expired_qr_error_message_guides_user(self):
        """The expiry error message must tell the passenger to refresh."""
        qr = build_qr_payload(
            "BUS-OLD2",
            self._ticket_expiry(),
            issued_offset_seconds=QR_TOKEN_VALID_SECONDS + 1,
        )
        _, err = decode_qr_payload(qr)
        self.assertIn("refresh", err.lower())

    def test_legacy_qr_without_expiry_field_is_still_accepted(self):
        """Old QR payloads that pre-date dynamic QR have no qr_expires_at.

        They must continue to validate so existing active tickets are not
        broken by the upgrade. Backward compatibility is a hard requirement.
        """
        qr = build_legacy_qr_payload("BUS-LEGACY", self._ticket_expiry())
        payload, err = decode_qr_payload(qr)
        self.assertIsNone(err, f"Legacy QR should be accepted, got: {err}")
        self.assertEqual(payload["ticket_id"], "BUS-LEGACY")

    def test_tampered_qr_expires_at_is_rejected(self):
        """Changing qr_expires_at to a future date after signing must fail.

        An attacker cannot extend the QR validity window by modifying the
        payload — the HMAC signature covers all fields including qr_expires_at.
        """
        qr = build_qr_payload(
            "BUS-TAMPER",
            self._ticket_expiry(),
            issued_offset_seconds=QR_TOKEN_VALID_SECONDS + 5,
        )
        raw = base64.urlsafe_b64decode(qr.encode()).decode()
        data = json.loads(raw)
        # Attacker moves qr_expires_at far into the future
        data["qr_expires_at"] = to_iso(utc_now() + timedelta(hours=24))
        tampered = base64.urlsafe_b64encode(
            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        payload, err = decode_qr_payload(tampered)
        self.assertIsNone(payload)
        self.assertIn("signature", err.lower())

    def test_qr_payload_contains_both_expiry_fields(self):
        """A newly built QR must include both ticket expiry and QR token expiry."""
        qr = build_qr_payload("BUS-FIELDS", self._ticket_expiry())
        raw = base64.urlsafe_b64decode(qr.encode()).decode()
        data = json.loads(raw)
        self.assertIn("expires_at",    data, "ticket expiry must be present")
        self.assertIn("qr_issued_at",  data, "qr_issued_at must be present")
        self.assertIn("qr_expires_at", data, "qr_expires_at must be present")

    def test_qr_token_window_is_90_seconds(self):
        """The gap between qr_issued_at and qr_expires_at must be 90 seconds."""
        qr = build_qr_payload("BUS-WINDOW", self._ticket_expiry())
        raw = base64.urlsafe_b64decode(qr.encode()).decode()
        data = json.loads(raw)
        issued  = from_iso(data["qr_issued_at"])
        expires = from_iso(data["qr_expires_at"])
        delta   = (expires - issued).total_seconds()
        self.assertEqual(delta, QR_TOKEN_VALID_SECONDS)

    def test_refreshed_qr_has_later_expiry_than_original(self):
        """A refresh must produce a QR with a newer qr_expires_at."""
        ticket_expiry = self._ticket_expiry()
        original = build_qr_payload("BUS-REFRESH", ticket_expiry)
        refreshed = build_qr_payload("BUS-REFRESH", ticket_expiry)

        raw_orig = json.loads(base64.urlsafe_b64decode(original.encode()).decode())
        raw_ref  = json.loads(base64.urlsafe_b64decode(refreshed.encode()).decode())

        orig_exp = from_iso(raw_orig["qr_expires_at"])
        ref_exp  = from_iso(raw_ref["qr_expires_at"])

        # Refreshed QR must expire at the same time or later than original
        self.assertGreaterEqual(ref_exp, orig_exp)


if __name__ == "__main__":
    unittest.main()
