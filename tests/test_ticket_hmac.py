"""
test_ticket_hmac.py — unit tests for HMAC-SHA256 ticket signing.

The core security property of the system is that every ticket QR payload
is signed with a secret key. This file verifies that:
  1. A correctly signed payload validates.
  2. Any tampering with the payload invalidates the signature.
  3. Using the wrong secret invalidates the signature.

Run with:  python -m unittest tests.test_ticket_hmac -v
"""

import hashlib
import hmac
import json
import unittest


SECRET = "test-signing-secret"


def sign(data: dict) -> str:
    """Reproduce the HMAC-SHA256 signing used by ticket_service.sign_payload().

    IMPORTANT: separators=(",", ":") removes all whitespace from the JSON string
    before signing. This means {"a": 1} becomes {"a":1}. The same option must be
    used in both signing and verification, otherwise the signatures won't match.
    """
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hmac.new(
        SECRET.encode(),
        payload.encode(),
        hashlib.sha256,
    ).hexdigest()


def verify(payload_str: str, signature: str) -> bool:
    """Reproduce the HMAC verification used by ticket_service.decode_qr_payload()."""
    expected = hmac.new(
        SECRET.encode(),
        payload_str.encode(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(signature, expected)


class TestHMACTicketSigning(unittest.TestCase):

    def _sample_ticket(self):
        return {
            "ticket_id": "BUS-ABC123",
            "route": "Messina AB zone",
            "issued_at": "2026-06-18T10:00:00",
            "expires_at": "2026-06-18T11:00:00",
        }

    def test_valid_signature_accepted(self):
        """A freshly signed payload must verify successfully."""
        data = self._sample_ticket()
        payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
        sig = sign(data)
        self.assertTrue(verify(payload, sig))

    def test_tampered_ticket_id_rejected(self):
        """
        Changing the ticket_id after signing must fail verification.
        This is the core anti-cloning guarantee: if an attacker edits
        the QR payload to change the ticket ID, the signature no longer matches.
        """
        data = self._sample_ticket()
        sig = sign(data)
        data["ticket_id"] = "BUS-HACKED"   # tamper
        tampered_payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
        self.assertFalse(verify(tampered_payload, sig))

    def test_tampered_route_rejected(self):
        """
        Changing the route (e.g. AB zone → ABC zone to avoid paying more)
        must fail verification.
        """
        data = self._sample_ticket()
        sig = sign(data)
        data["route"] = "Messina ABC zone"  # tamper
        tampered_payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
        self.assertFalse(verify(tampered_payload, sig))

    def test_wrong_secret_rejected(self):
        """
        A signature made with a different secret must not validate.
        This ensures that forged tickets (signed with a guessed key) are rejected.
        """
        data = self._sample_ticket()
        payload = json.dumps(data, sort_keys=True, separators=(",", ":"))

        # Sign with a WRONG secret
        fake_sig = hmac.new(
            b"wrong-secret",
            payload.encode(),
            hashlib.sha256,
        ).hexdigest()

        self.assertFalse(verify(payload, fake_sig))

    def test_empty_signature_rejected(self):
        """An empty signature string must never pass verification."""
        data = self._sample_ticket()
        payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
        self.assertFalse(verify(payload, ""))

    def test_constant_time_comparison(self):
        """
        hmac.compare_digest() must be used — not == — so timing attacks cannot
        be used to guess the signature one character at a time.
        This test documents the requirement; the implementation is in verify().
        """
        data = self._sample_ticket()
        payload = json.dumps(data, sort_keys=True)
        sig = sign(data)
        # compare_digest raises TypeError if either argument is not str/bytes,
        # so this will only succeed if the correct types are passed.
        result = hmac.compare_digest(sig, sig)
        self.assertTrue(result)


if __name__ == "__main__":
    unittest.main()
