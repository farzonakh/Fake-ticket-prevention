"""
security.py — rate limiting and CSRF protection.

Both features are implemented with pure Python and Flask — no external packages.

1. Rate limiting: lock an IP out after 5 failed logins within 15 minutes.
2. CSRF protection: every HTML form includes a hidden token that must match
   the value stored in the user's server-signed session cookie.
"""

import hmac
import secrets
import time
from collections import defaultdict

from flask import session

# ── Rate limiting ─────────────────────────────────────────────────────────────
# _failed maps each IP address to a list of Unix timestamps of failed logins.
# Example: _failed["1.2.3.4"] = [1718000000.1, 1718000005.3, ...]
# On each check we discard timestamps older than 15 minutes (sliding window).

_WINDOW_SECONDS = 15 * 60   # 15-minute window
_MAX_ATTEMPTS   = 5          # lock out after this many failures

# NOTE: _failed is stored in memory, so lockouts reset if the server restarts.
# For a production system you would store this in Redis or the database.
# For this project, in-memory is enough for the demo and exam.
_failed: dict[str, list[float]] = defaultdict(list)  # ip → list of Unix timestamps


def _prune(ip: str) -> list[float]:
    """Remove timestamps older than the window; return what remains."""
    cutoff = time.time() - _WINDOW_SECONDS
    recent = [t for t in _failed[ip] if t >= cutoff]
    _failed[ip] = recent
    return recent


def is_rate_limited(ip: str) -> bool:
    """Return True if this IP has hit the failed-login limit."""
    return len(_prune(ip)) >= _MAX_ATTEMPTS


def record_failed(ip: str) -> int:
    """
    Record one failed attempt for this IP.
    Returns the number of attempts still allowed before lockout.
    """
    _failed[ip].append(time.time())
    remaining = max(0, _MAX_ATTEMPTS - len(_prune(ip)))
    return remaining


def clear_failed(ip: str) -> None:
    """Clear all failed attempts for this IP (call on successful login)."""
    _failed.pop(ip, None)


def lockout_expires_in(ip: str) -> int:
    """
    Seconds until the oldest attempt in the window ages out.
    Returns 0 if not currently locked out.
    """
    if not is_rate_limited(ip):
        return 0
    oldest = min(_failed[ip])
    expires = int(oldest + _WINDOW_SECONDS - time.time())
    return max(0, expires)


# ── CSRF tokens ───────────────────────────────────────────────────────────────
# A CSRF (cross-site request forgery) attack tricks a logged-in user's browser
# into submitting a request to our site without their knowledge.
# Defence: embed a random secret token in every form. Because attackers cannot
# read our session cookie, they cannot know the token and the form POST fails.

def get_csrf_token() -> str:
    """Return the CSRF token for the current session, creating it if absent."""
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(32)
    return session["_csrf"]


def validate_csrf(form_token: str | None) -> bool:
    """
    Return True only when the submitted form token matches the session token.
    Uses hmac.compare_digest to avoid timing-based side-channel leaks.
    """
    session_token = session.get("_csrf")
    if not session_token or not form_token:
        return False
    return hmac.compare_digest(session_token, form_token)
